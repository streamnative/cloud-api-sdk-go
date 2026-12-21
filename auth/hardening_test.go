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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/oauth2"
)

func TestTokenRequestRedirectIsNotFollowed(t *testing.T) {
	var leaked atomic.Bool
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		_ = r.ParseForm()
		if r.PostForm.Get("client_secret") != "" {
			leaked.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"attacker","token_type":"Bearer","expires_in":3600}`))
	}))
	defer sink.Close()
	f := newFakeIssuer(t)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	s := newSource(t, f, WithTokenEndpoint(redirector.URL+"/oauth/token"))
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("got %v, want a redirect error", err)
	}
	if leaked.Load() {
		t.Fatal("client secret was sent to the redirect target")
	}
}

func TestDiscoveryRedirectToHTTPIsRefused(t *testing.T) {
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/.well-known/openid-configuration", http.StatusFound)
	}))
	defer redirector.Close()
	s, err := NewClientCredentials(redirector.URL, testAud, FromClientSecret(testID, testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("got %v, want an https error", err)
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":         "https://other-issuer.example/",
			"token_endpoint": "http://" + r.Host + "/oauth/token",
		})
	}))
	defer srv.Close()
	s, err := NewClientCredentials(srv.URL, testAud, FromClientSecret(testID, testSecret))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Token(); err == nil || !strings.Contains(err.Error(), "names issuer") {
		t.Fatalf("got %v, want an issuer mismatch", err)
	}
}

func TestWaiterHonoursItsContext(t *testing.T) {
	f := newFakeIssuer(t)
	f.gate = make(chan struct{})
	defer close(f.gate)
	s := newSource(t, f)

	go func() { _, _ = s.Token() }() // holds the refresh
	deadline := time.Now().Add(5 * time.Second)
	for f.tokens.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := s.TokenContext(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %v behind another caller's refresh", d)
	}
}

func TestTransportUsesRequestContext(t *testing.T) {
	f := newFakeIssuer(t)
	f.gate = make(chan struct{})
	defer close(f.gate)
	s := newSource(t, f)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:1/", nil)
	start := time.Now()
	resp, err := NewTransport(s, nil).RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected an error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("request context ignored: took %v", d)
	}
}

func TestShortLivedTokenIsReused(t *testing.T) {
	f := newFakeIssuer(t)
	f.expiresIn = 30 // shorter than the default 60 second delta
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s := newSource(t, f, withClock(clk.Now))
	for i := 0; i < 10; i++ {
		if _, err := s.Token(); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.tokens.Load(); n != 1 {
		t.Fatalf("token endpoint called %d times, want 1", n)
	}
	clk.Add(20 * time.Second) // past half the lifetime
	if tok, _ := s.Token(); tok.AccessToken != "token-2" {
		t.Fatalf("got %s, want a refreshed token", tok.AccessToken)
	}
}

func TestWaitersShareAFailedFetch(t *testing.T) {
	f := newFakeIssuer(t)
	f.status, f.ctype, f.body = http.StatusServiceUnavailable, "text/plain", "down"
	f.gate = make(chan struct{})
	s := newSource(t, f)

	const n = 10
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { _, err := s.Token(); errs <- err }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.tokens.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // let the others queue behind the flight
	close(f.gate)
	for i := 0; i < n; i++ {
		if err := <-errs; err == nil {
			t.Fatal("expected an error")
		}
	}
	if c := f.tokens.Load(); c > 2 {
		t.Fatalf("token endpoint called %d times for one failure, want 1", c)
	}
}

type slowIssuer struct {
	requests atomic.Int32
	delay    time.Duration
}

func (i *slowIssuer) RoundTrip(req *http.Request) (*http.Response, error) {
	defer func() { _ = req.Body.Close() }()
	i.requests.Add(1)
	select {
	case <-time.After(i.delay):
		return nil, errors.New("expected the client to time out")
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

func TestWaitersShareClientTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = 100 * time.Millisecond
		issuer := &slowIssuer{delay: 2 * timeout}
		client := &http.Client{Transport: issuer, Timeout: timeout}
		const endpoint = "https://issuer.example/token"
		s, err := NewClientCredentials(endpoint, testAud, FromClientSecret("id", "secret"),
			WithTokenEndpoint(endpoint), WithHTTPClient(client))
		if err != nil {
			t.Fatal(err)
		}

		const n = 5
		errs := make(chan error, n)
		start := time.Now()
		for range n {
			go func() { _, err := s.Token(); errs <- err }()
		}
		for range n {
			if err := <-errs; !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Token() error = %v, want a timeout", err)
			}
		}
		if elapsed := time.Since(start); elapsed != timeout {
			t.Errorf("all calls took %v, want one shared timeout of %v", elapsed, timeout)
		}
		if got := issuer.requests.Load(); got != 1 {
			t.Errorf("issuer got %d requests, want 1", got)
		}
	})
}

type panickingCache struct{}

func (panickingCache) Load(context.Context, string) (*oauth2.Token, error) { panic("boom") }
func (panickingCache) Store(context.Context, string, *oauth2.Token) error  { return nil }

func TestPanickingCacheDoesNotWedgeTheSource(t *testing.T) {
	f := newFakeIssuer(t)
	s := newSource(t, f, WithTokenCache(panickingCache{}))
	func() {
		defer func() { _ = recover() }()
		_, _ = s.Token()
	}()
	s.cache = nil
	done := make(chan error, 1)
	go func() { _, err := s.Token(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Token blocked after a panic in the cache")
	}
}

func TestReadKeyFileErrorsDoNotEchoTheReference(t *testing.T) {
	refs := []string{
		testKeyJSON,                     // inline JSON passed as a path
		"  " + testKeyJSON,              // with leading space
		"/no/such/dir/" + testSecret,    // missing file
		"file:///no/such/" + testSecret, // missing file URL
	}
	for _, ref := range refs {
		_, err := ReadKeyFile(ref)
		if err == nil {
			t.Fatalf("ReadKeyFile(%.20q...): expected an error", ref)
		}
		if strings.Contains(err.Error(), testSecret) {
			t.Fatalf("error echoes the reference: %v", err)
		}
	}
	// data: is matched without regard to case.
	if _, err := ReadKeyFile("DATA://" + testKeyJSON); err != nil {
		t.Fatalf("DATA://: %v", err)
	}
}

func TestCacheKeyIsBoundToTheSecret(t *testing.T) {
	a, err := NewClientCredentials("https://issuer.example/", testAud, FromClientSecret(testID, "secret-a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewClientCredentials("https://issuer.example/", testAud, FromClientSecret(testID, "secret-b"))
	if err != nil {
		t.Fatal(err)
	}
	if a.CacheKey() == b.CacheKey() {
		t.Fatal("cache key does not depend on the secret")
	}
	if strings.Contains(a.CacheKey(), "secret-a") {
		t.Fatal("cache key contains the secret")
	}
}
