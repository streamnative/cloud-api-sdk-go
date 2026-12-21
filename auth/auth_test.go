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

package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

const (
	testID     = "test-client-id"
	testSecret = "s3cr3t-value-never-printed"
	testAud    = "urn:test:audience"
)

var testKeyJSON = fmt.Sprintf(`{"type":"sn_service_account","client_id":%q,"client_secret":%q,"client_email":"sa@example.test"}`,
	testID, testSecret)

// fakeIssuer is an OAuth2 issuer with OpenID Connect discovery and a
// client-credentials token endpoint.
type fakeIssuer struct {
	*httptest.Server
	discoveries atomic.Int32
	tokens      atomic.Int32
	expiresIn   int
	// status and body, when set, replace the token response.
	status int
	body   string
	ctype  string
	// gate, when set, blocks each token request until it is closed.
	gate chan struct{}
	// tokenEndpoint overrides the advertised token endpoint.
	tokenEndpoint string
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{expiresIn: 3600}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		f.discoveries.Add(1)
		te := f.tokenEndpoint
		if te == "" {
			te = f.URL + "/oauth/token"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.URL + "/", "token_endpoint": te})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		n := f.tokens.Add(1)
		if f.gate != nil {
			<-f.gate
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("audience") != testAud {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		if f.status != 0 {
			w.Header().Set("Content-Type", f.ctype)
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(f.body))
			return
		}
		if r.PostForm.Get("client_id") != testID || r.PostForm.Get("client_secret") != testSecret {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"access_denied","error_description":"Unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("token-%d", n),
			"token_type":   "Bearer",
			"expires_in":   f.expiresIn,
		})
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newSource(t *testing.T, f *fakeIssuer, opts ...Option) *ClientCredentials {
	t.Helper()
	s, err := NewClientCredentials(f.URL+"/", testAud, FromKeyFileData([]byte(testKeyJSON)), opts...)
	if err != nil {
		t.Fatalf("NewClientCredentials: %v", err)
	}
	return s
}

func TestParseKeyFile(t *testing.T) {
	k, err := ParseKeyFile([]byte(testKeyJSON))
	if err != nil {
		t.Fatal(err)
	}
	if k.ClientID != testID || k.ClientSecret != testSecret || k.ClientEmail != "sa@example.test" {
		t.Fatalf("unexpected key file: %+v", *k)
	}

	bad := map[string]string{ //nolint:gosec // G101: test fixtures, not credentials
		"wrong type":     `{"type":"other","client_id":"a","client_secret":"b"}`,
		"missing type":   `{"client_id":"a","client_secret":"b"}`,
		"missing secret": `{"type":"sn_service_account","client_id":"a"}`,
		"missing id":     `{"type":"sn_service_account","client_secret":"b"}`,
		"invalid json":   `{"type":"sn_service_account","client_secret":"` + testSecret + `"`,
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := ParseKeyFile([]byte(in))
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Fatalf("error leaks the secret: %v", err)
			}
		})
	}
}

func TestReadKeyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "key.json")
	if err := os.WriteFile(p, []byte(testKeyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	refs := map[string]string{
		"path":         p,
		"file URL":     "file://" + p,
		"data://":      "data://" + testKeyJSON,
		"data base64":  "data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(testKeyJSON)),
		"data plain":   "data:application/json," + testKeyJSON,
		"data newline": "data:application/json," + strings.ReplaceAll(testKeyJSON, ",", ",\n"),
	}
	for name, ref := range refs {
		t.Run(name, func(t *testing.T) {
			k, err := ReadKeyFile(ref)
			if err != nil {
				t.Fatal(err)
			}
			if k.ClientID != testID || k.ClientSecret != testSecret {
				t.Fatalf("unexpected key file: %v", k)
			}
		})
	}
	for _, ref := range []string{filepath.Join(dir, "missing.json"), "data:application/json;base64,!!!", "data:"} {
		if _, err := ReadKeyFile(ref); err == nil {
			t.Errorf("ReadKeyFile(%q): expected an error", ref)
		}
	}
}

func TestKeyFileRedactsSecret(t *testing.T) {
	k := &KeyFile{Type: KeyFileTypeServiceAccount, ClientID: testID, ClientSecret: testSecret}
	for _, s := range []string{
		fmt.Sprint(k), fmt.Sprintf("%v", *k), fmt.Sprintf("%+v", k), fmt.Sprintf("%#v", k),
		fmt.Sprintf("%#v", *k), k.String(),
	} {
		if strings.Contains(s, testSecret) {
			t.Fatalf("formatted key file leaks the secret: %s", s)
		}
		if !strings.Contains(s, testID) {
			t.Fatalf("formatted key file lacks the client ID: %s", s)
		}
	}
}

func TestCredentials(t *testing.T) {
	k, err := FromClientSecret(testID, testSecret).Load()
	if err != nil || k.ClientID != testID || k.ClientSecret != testSecret {
		t.Fatalf("FromClientSecret: %v %v", k, err)
	}
	if _, err := FromClientSecret("", testSecret).Load(); err == nil {
		t.Fatal("FromClientSecret with empty ID: expected an error")
	}
	var nilKey *KeyFile
	if _, err := nilKey.Load(); err == nil {
		t.Fatal("nil *KeyFile: expected an error")
	}
	// Load returns a copy.
	orig := &KeyFile{ClientID: "a", ClientSecret: "b"}
	c, _ := orig.Load()
	c.ClientID = "changed"
	if orig.ClientID != "a" {
		t.Fatal("Load did not copy")
	}
}

func TestClientCredentialsToken(t *testing.T) {
	f := newFakeIssuer(t)
	s := newSource(t, f)

	tok, err := s.Token()
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "token-1" || tok.TokenType != "Bearer" || tok.Expiry.IsZero() {
		t.Fatalf("unexpected token: %+v", tok)
	}
	tok2, err := s.Token()
	if err != nil {
		t.Fatal(err)
	}
	if tok2.AccessToken != "token-1" {
		t.Fatalf("token was not reused: %s", tok2.AccessToken)
	}
	if d, n := f.discoveries.Load(), f.tokens.Load(); d != 1 || n != 1 {
		t.Fatalf("discoveries=%d tokens=%d, want 1 and 1", d, n)
	}
	// Mutating a returned token does not change the cached one.
	tok2.AccessToken = "mutated"
	if tok3, _ := s.Token(); tok3.AccessToken != "token-1" {
		t.Fatalf("cached token was mutated: %s", tok3.AccessToken)
	}
}

func TestClientCredentialsRefreshBeforeExpiry(t *testing.T) {
	f := newFakeIssuer(t)
	f.expiresIn = 600
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := newSource(t, f, withClock(clk.Now), WithExpiryDelta(time.Minute))

	if tok, _ := s.Token(); tok.AccessToken != "token-1" {
		t.Fatalf("got %s", tok.AccessToken)
	}
	clk.Add(8 * time.Minute) // 2 minutes left: still valid
	if tok, _ := s.Token(); tok.AccessToken != "token-1" {
		t.Fatalf("refreshed too early: %s", tok.AccessToken)
	}
	clk.Add(90 * time.Second) // 30 seconds left: inside the delta
	if tok, _ := s.Token(); tok.AccessToken != "token-2" {
		t.Fatalf("did not refresh before expiry: %s", tok.AccessToken)
	}
	if d := f.discoveries.Load(); d != 1 {
		t.Fatalf("discovery ran %d times, want 1", d)
	}
}

func TestClientCredentialsConcurrentCallersShareOneRequest(t *testing.T) {
	f := newFakeIssuer(t)
	f.gate = make(chan struct{})
	s := newSource(t, f)

	const n = 20
	var wg sync.WaitGroup
	got := make([]string, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := s.Token()
			errs[i] = err
			if err == nil {
				got[i] = tok.AccessToken
			}
		}(i)
	}
	// Let the first request reach the server, then release it.
	deadline := time.Now().Add(5 * time.Second)
	for f.tokens.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(f.gate)
	wg.Wait()
	for i := range got {
		if errs[i] != nil || got[i] != "token-1" {
			t.Fatalf("caller %d: token=%q err=%v", i, got[i], errs[i])
		}
	}
	if c := f.tokens.Load(); c != 1 {
		t.Fatalf("token endpoint called %d times, want 1", c)
	}
}

func TestClientCredentialsInvalidate(t *testing.T) {
	f := newFakeIssuer(t)
	s := newSource(t, f)
	tok, _ := s.Token()
	s.Invalidate("some-other-token") // not current: no effect
	if again, _ := s.Token(); again.AccessToken != tok.AccessToken {
		t.Fatal("invalidating another token dropped the current one")
	}
	s.Invalidate(tok.AccessToken)
	if again, _ := s.Token(); again.AccessToken != "token-2" {
		t.Fatalf("got %s after invalidate, want token-2", again.AccessToken)
	}
}

func TestClientCredentialsErrors(t *testing.T) {
	t.Run("rejected credentials", func(t *testing.T) {
		f := newFakeIssuer(t)
		s, err := NewClientCredentials(f.URL, testAud, FromClientSecret(testID, "wrong-"+testSecret))
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Token()
		var te *TokenError
		if !errors.As(err, &te) || te.Code != "access_denied" || te.StatusCode != 401 {
			t.Fatalf("got %v, want a TokenError access_denied", err)
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Fatalf("error leaks the secret: %v", err)
		}
	})
	t.Run("non-JSON error", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.status, f.ctype, f.body = http.StatusBadGateway, "text/html", "<html>"+testSecret+"</html>"
		_, err := newSource(t, f).Token()
		var te *TokenError
		if !errors.As(err, &te) || te.StatusCode != http.StatusBadGateway {
			t.Fatalf("got %v", err)
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Fatalf("error echoes the response body: %v", err)
		}
	})
	t.Run("no access token", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.status, f.ctype, f.body = http.StatusOK, "application/json", `{"token_type":"Bearer"}`
		if _, err := newSource(t, f).Token(); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("unsupported token type", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.status, f.ctype, f.body = http.StatusOK, "application/json", `{"access_token":"x","token_type":"mac"}`
		if _, err := newSource(t, f).Token(); err == nil {
			t.Fatal("expected an error")
		}
	})
	t.Run("error is not cached", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.status, f.ctype, f.body = http.StatusServiceUnavailable, "text/plain", "busy"
		s := newSource(t, f)
		if _, err := s.Token(); err == nil {
			t.Fatal("expected an error")
		}
		f.status = 0
		if tok, err := s.Token(); err != nil || tok.AccessToken == "" {
			t.Fatalf("second call: %v", err)
		}
	})
	t.Run("discovery advertises http token endpoint", func(t *testing.T) {
		f := newFakeIssuer(t)
		f.tokenEndpoint = "http://example.com/oauth/token"
		_, err := newSource(t, f).Token()
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("got %v, want an https error", err)
		}
	})
	t.Run("discovery 404", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		s, err := NewClientCredentials(srv.URL, testAud, FromClientSecret(testID, testSecret))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Token(); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestNewClientCredentialsValidation(t *testing.T) {
	creds := FromClientSecret(testID, testSecret)
	cases := []struct {
		name, issuer, aud string
		creds             Credentials
		opts              []Option
	}{
		{"empty issuer", "", testAud, creds, nil},
		{"empty audience", "https://issuer.example", "", creds, nil},
		{"nil creds", "https://issuer.example", testAud, nil, nil},
		{"http issuer", "http://issuer.example", testAud, creds, nil},
		{"bad scheme", "ftp://issuer.example", testAud, creds, nil},
		{"bad creds", "https://issuer.example", testAud, FromKeyFileData([]byte("{}")), nil},
		{"http token endpoint", "https://issuer.example", testAud, creds,
			[]Option{WithTokenEndpoint("http://issuer.example/token")}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := NewClientCredentials(c.issuer, c.aud, c.creds, c.opts...); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	for _, host := range []string{"127.0.0.1", "LOCALHOST", "LocalHost"} {
		if _, err := NewClientCredentials("http://"+host+":1/", testAud, creds); err != nil {
			t.Errorf("loopback http issuer %q: %v", host, err)
		}
	}
}

func TestWithTokenEndpointSkipsDiscovery(t *testing.T) {
	f := newFakeIssuer(t)
	s := newSource(t, f, WithTokenEndpoint(f.URL+"/oauth/token"), WithHTTPClient(f.Client()))
	if _, err := s.Token(); err != nil {
		t.Fatal(err)
	}
	if d := f.discoveries.Load(); d != 0 {
		t.Fatalf("discovery ran %d times, want 0", d)
	}
}

type memCache struct {
	mu     sync.Mutex
	m      map[string]*oauth2.Token
	stores int
	err    error
}

func (c *memCache) Load(_ context.Context, key string) (*oauth2.Token, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	return c.m[key], nil
}

func (c *memCache) Store(_ context.Context, key string, tok *oauth2.Token) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stores++
	if c.err != nil {
		return c.err
	}
	c.m[key] = tok
	return nil
}

func TestTokenCache(t *testing.T) {
	f := newFakeIssuer(t)
	cache := &memCache{m: map[string]*oauth2.Token{}}

	s1 := newSource(t, f, WithTokenCache(cache))
	tok, err := s1.Token()
	if err != nil {
		t.Fatal(err)
	}
	if cache.stores != 1 {
		t.Fatalf("stores=%d, want 1", cache.stores)
	}

	// A second source with the same identity uses the cached token.
	s2 := newSource(t, f, WithTokenCache(cache))
	tok2, err := s2.Token()
	if err != nil || tok2.AccessToken != tok.AccessToken || f.tokens.Load() != 1 {
		t.Fatalf("cache not used: %v %v tokens=%d", tok2, err, f.tokens.Load())
	}

	// A rejected token is not taken from the cache again.
	s2.Invalidate(tok2.AccessToken)
	tok3, err := s2.Token()
	if err != nil || tok3.AccessToken == tok.AccessToken {
		t.Fatalf("rejected token reused from cache: %v %v", tok3, err)
	}

	// A different client ID gets a different key.
	other, _ := NewClientCredentials(f.URL+"/", testAud, FromClientSecret("other", "x"), WithTokenCache(cache))
	if other.CacheKey() == s1.CacheKey() {
		t.Fatal("cache keys collide across client IDs")
	}

	// Cache errors are not fatal.
	broken := &memCache{m: map[string]*oauth2.Token{}, err: errors.New("disk full")}
	if _, err := newSource(t, f, WithTokenCache(broken)).Token(); err != nil {
		t.Fatalf("cache error was fatal: %v", err)
	}
}

func TestTransport(t *testing.T) {
	f := newFakeIssuer(t)
	s := newSource(t, f)

	var seen []string
	var unauthorized atomic.Bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		if unauthorized.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	client := &http.Client{Transport: NewTransport(s, nil)}
	req, _ := http.NewRequest(http.MethodGet, api.URL, nil)
	req.Header.Set("X-Keep", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if req.Header.Get("Authorization") != "" {
		t.Fatal("transport modified the caller's request")
	}

	unauthorized.Store(true)
	resp, err = client.Get(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	unauthorized.Store(false)
	resp, err = client.Get(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	want := []string{"Bearer token-1", "Bearer token-1", "Bearer token-2"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("Authorization headers %v, want %v", seen, want)
	}
}

type failingSource struct{}

func (failingSource) Token() (*oauth2.Token, error) { return nil, errors.New("no token") }

func TestTransportTokenError(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	roundTrip := func(rt http.RoundTripper) error {
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
			t.Fatal("got a response with an error")
		}
		return err
	}
	if err := roundTrip(NewTransport(failingSource{}, nil)); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("got %v, want the token error", err)
	}
	if err := roundTrip(NewTransport(nil, nil)); err == nil {
		t.Fatal("nil source: expected an error")
	}
}
