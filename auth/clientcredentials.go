// Copyright 2026 StreamNative
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The token caching behaviour in this file (a 60 second expiry delta and
// dropping a token the server rejects) follows pkg/auth/cache/cache.go in
// github.com/streamnative/streamnative-mcp-server (Apache-2.0); the code has
// been rewritten.

package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"golang.org/x/oauth2"
)

const (
	// DefaultExpiryDelta is how long before its expiry a token is replaced.
	// For a token that lives less than twice as long, half its lifetime is
	// used instead.
	DefaultExpiryDelta = 60 * time.Second
	// defaultHTTPTimeout bounds each discovery and token request when the
	// caller does not supply an HTTP client.
	defaultHTTPTimeout = 30 * time.Second
	maxRedirects       = 5
)

// TokenCache keeps access tokens between processes, for example in a CLI's
// own credential store. The SDK has no implementation: by default tokens are
// kept in memory only, and nothing is written to disk.
//
// key identifies the issuer, audience and client ID; a cache must not return
// a token stored under a different key. Errors from a cache are not fatal: on
// a Load error the token source asks the token endpoint, and a Store error is
// ignored.
type TokenCache interface {
	// Load returns the cached token for key, or nil and no error if there
	// is none.
	Load(ctx context.Context, key string) (*oauth2.Token, error)
	// Store saves tok under key.
	Store(ctx context.Context, key string, tok *oauth2.Token) error
}

// Option configures a ClientCredentials token source.
type Option func(*ClientCredentials)

// WithHTTPClient sets the HTTP client used for discovery and token requests.
// The default has a 30 second timeout and the system's root CAs. The client
// is copied, and the copy refuses redirects that would leave https or resend
// the credentials.
func WithHTTPClient(c *http.Client) Option {
	return func(s *ClientCredentials) {
		if c != nil {
			s.client = c
		}
	}
}

// WithTokenEndpoint sets the token endpoint and skips OpenID Connect
// discovery.
func WithTokenEndpoint(tokenURL string) Option {
	return func(s *ClientCredentials) { s.tokenURL = tokenURL }
}

// WithExpiryDelta sets how long before expiry a token is replaced.
func WithExpiryDelta(d time.Duration) Option {
	return func(s *ClientCredentials) {
		if d >= 0 {
			s.expiryDelta = d
		}
	}
}

// WithTokenCache sets a TokenCache to consult before the token endpoint.
func WithTokenCache(c TokenCache) Option {
	return func(s *ClientCredentials) { s.cache = c }
}

// withClock replaces time.Now, for tests.
func withClock(now func() time.Time) Option {
	return func(s *ClientCredentials) { s.now = now }
}

// ClientCredentials is an oauth2.TokenSource that gets access tokens with
// the OAuth2 client-credentials grant and replaces them before they expire.
// It is safe for concurrent use; concurrent callers share one request to the
// token endpoint, and each caller stops waiting when its context ends.
type ClientCredentials struct {
	issuer      string
	audience    string
	key         *KeyFile
	client      *http.Client
	expiryDelta time.Duration
	cache       TokenCache
	now         func() time.Time

	mu       sync.Mutex
	tokenURL string
	token    *oauth2.Token
	delta    time.Duration // expiry delta for token
	rejected string        // access token the server rejected; never reused
	inflight *flight       // the running fetch, if any
}

// flight is one fetch that concurrent callers share. done is closed when it
// ends; err is then its result.
type flight struct {
	done chan struct{}
	err  error
}

var _ oauth2.TokenSource = (*ClientCredentials)(nil)

// NewClientCredentials returns a token source for the given issuer and
// audience. The credentials are loaded once, here; no request is made until
// the first token is needed.
func NewClientCredentials(issuer, audience string, creds Credentials, opts ...Option) (*ClientCredentials, error) {
	if issuer == "" {
		return nil, errors.New("auth: issuer is empty")
	}
	if audience == "" {
		return nil, errors.New("auth: audience is empty")
	}
	if creds == nil {
		return nil, errors.New("auth: credentials are nil")
	}
	if _, err := checkURL("issuer", issuer); err != nil {
		return nil, err
	}
	key, err := creds.Load()
	if err != nil {
		return nil, err
	}
	s := &ClientCredentials{
		issuer:      issuer,
		audience:    audience,
		key:         key,
		client:      &http.Client{Timeout: defaultHTTPTimeout},
		expiryDelta: DefaultExpiryDelta,
		now:         time.Now,
	}
	for _, o := range opts {
		o(s)
	}
	if s.tokenURL != "" {
		if _, err := checkURL("token endpoint", s.tokenURL); err != nil {
			return nil, err
		}
	}
	c := *s.client
	c.CheckRedirect = checkRedirect
	s.client = &c
	return s, nil
}

// checkRedirect refuses to follow a redirect of a token request, which
// would resend the client secret, and any redirect that leaves https.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return errors.New("auth: too many redirects")
	}
	if via[0].Method != http.MethodGet {
		return fmt.Errorf("auth: refusing to follow a redirect of a %s request", via[0].Method)
	}
	if _, err := checkURL("redirect", req.URL.String()); err != nil {
		return err
	}
	return nil
}

// ClientID returns the client ID the token source authenticates as.
func (s *ClientCredentials) ClientID() string { return s.key.ClientID }

// CacheKey returns the key under which tokens are kept in a TokenCache. It
// names the issuer, audience and client ID, and includes a SHA-256 digest of
// the client secret, so that a token is only reused by a caller that holds
// the same secret. The key holds no secret, but a TokenCache holds tokens
// and must not be shared with anyone who should not have them.
func (s *ClientCredentials) CacheKey() string {
	sum := sha256.Sum256([]byte(s.key.ClientSecret))
	return fmt.Sprintf("%q %q %q %x", s.issuer, s.audience, s.key.ClientID, sum)
}

// Token returns a valid access token, getting a new one if the current one
// is missing, rejected or about to expire.
func (s *ClientCredentials) Token() (*oauth2.Token, error) {
	return s.TokenContext(context.Background())
}

// TokenContext is Token with a context for the requests it makes and for
// waiting on another caller's request.
func (s *ClientCredentials) TokenContext(ctx context.Context) (*oauth2.Token, error) {
	for {
		s.mu.Lock()
		if s.validLocked(s.token, s.delta) {
			tok := copyToken(s.token)
			s.mu.Unlock()
			return tok, nil
		}
		if f := s.inflight; f != nil {
			s.mu.Unlock()
			select {
			case <-f.done:
				// Share the flight's failure rather than retrying it
				// once per waiter. A cancelled fetcher is not a failure
				// of the token endpoint, so then try again.
				if f.err != nil && !errors.Is(f.err, context.Canceled) && !errors.Is(f.err, context.DeadlineExceeded) {
					return nil, f.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		f := &flight{done: make(chan struct{})}
		s.inflight = f
		s.mu.Unlock()
		return s.runFlight(ctx, f)
	}
}

// runFlight runs one fetch for f and publishes its result. The deferred
// function ends the flight even if a TokenCache panics.
func (s *ClientCredentials) runFlight(ctx context.Context, f *flight) (tok *oauth2.Token, err error) {
	var delta time.Duration
	defer func() {
		s.mu.Lock()
		s.inflight = nil
		if tok != nil && err == nil {
			s.token, s.delta = tok, delta
		}
		f.err = err
		if f.err == nil && tok == nil {
			f.err = errors.New("auth: token fetch did not complete")
		}
		close(f.done)
		s.mu.Unlock()
	}()
	tok, delta, err = s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	return copyToken(tok), nil
}

// fetch gets a token from the cache or the token endpoint. Only one fetch
// runs at a time.
func (s *ClientCredentials) fetch(ctx context.Context) (*oauth2.Token, time.Duration, error) {
	if s.cache != nil {
		if tok, err := s.cache.Load(ctx, s.CacheKey()); err == nil && tok != nil {
			delta := s.deltaFor(tok)
			s.mu.Lock()
			ok := s.validLocked(tok, delta)
			s.mu.Unlock()
			if ok {
				return copyToken(tok), delta, nil
			}
		}
	}
	s.mu.Lock()
	tokenURL := s.tokenURL
	s.mu.Unlock()
	if tokenURL == "" {
		u, err := discoverTokenEndpoint(ctx, s.client, s.issuer)
		if err != nil {
			return nil, 0, err
		}
		s.mu.Lock()
		s.tokenURL = u
		s.mu.Unlock()
		tokenURL = u
	}
	tok, err := exchangeClientCredentials(ctx, s.client, tokenURL, s.key, s.audience, s.now())
	if err != nil {
		return nil, 0, err
	}
	if s.cache != nil {
		_ = s.cache.Store(ctx, s.CacheKey(), copyToken(tok))
	}
	return tok, s.deltaFor(tok), nil
}

// deltaFor returns the expiry delta for a token: the configured delta, or
// half the token's remaining lifetime if that is shorter, so that a
// short-lived token is still reused.
func (s *ClientCredentials) deltaFor(t *oauth2.Token) time.Duration {
	if t.Expiry.IsZero() {
		return 0
	}
	if half := t.Expiry.Round(0).Sub(s.now()) / 2; half < s.expiryDelta {
		if half < 0 {
			return 0
		}
		return half
	}
	return s.expiryDelta
}

// Invalidate drops accessToken if it is the current token, so the next call
// gets a new one. A transport calls it when the API server answers 401.
// The rejected token is also never taken from a TokenCache again.
func (s *ClientCredentials) Invalidate(accessToken string) {
	if accessToken == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rejected = accessToken
	if s.token != nil && s.token.AccessToken == accessToken {
		s.token = nil
	}
}

func (s *ClientCredentials) validLocked(t *oauth2.Token, delta time.Duration) bool {
	if t == nil || t.AccessToken == "" || t.AccessToken == s.rejected {
		return false
	}
	if t.Expiry.IsZero() {
		return true
	}
	return s.now().Before(t.Expiry.Round(0).Add(-delta))
}

func copyToken(t *oauth2.Token) *oauth2.Token {
	c := *t
	return &c
}
