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

package config

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"
	"k8s.io/client-go/rest"

	"github.com/streamnative/cloud-api-sdk-go/auth"
)

func TestDefault(t *testing.T) {
	c := Default()
	if c.Issuer != DefaultIssuer || c.Audience != DefaultAudience || c.APIServer != DefaultAPIServer || c.CAData != nil {
		t.Fatalf("unexpected default: %+v", c)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c = Default(WithIssuer("https://i.example/"), WithAudience("aud"), WithAPIServer("https://api.example"),
		WithCAData([]byte("pem")))
	if c.Issuer != "https://i.example/" || c.Audience != "aud" || c.APIServer != "https://api.example" ||
		string(c.CAData) != "pem" {
		t.Fatalf("options not applied: %+v", c)
	}
}

func TestFromEnvironment(t *testing.T) {
	t.Setenv(EnvIssuer, "https://env-issuer.example/")
	t.Setenv(EnvAudience, "")
	t.Setenv(EnvAPIServer, "https://env-api.example")

	if c := Default(); c.Issuer != DefaultIssuer {
		t.Fatal("Default read the environment without FromEnvironment")
	}
	c := Default(FromEnvironment())
	if c.Issuer != "https://env-issuer.example/" || c.APIServer != "https://env-api.example" {
		t.Fatalf("environment not applied: %+v", c)
	}
	if c.Audience != DefaultAudience {
		t.Fatalf("empty variable overrode the audience: %q", c.Audience)
	}
	// Later options win.
	if c := Default(FromEnvironment(), WithIssuer("https://x.example/")); c.Issuer != "https://x.example/" {
		t.Fatalf("got %q", c.Issuer)
	}
}

func TestValidate(t *testing.T) {
	bad := []Config{
		Default(WithIssuer("")),
		Default(WithAudience("")),
		Default(WithAPIServer("")),
		Default(WithAPIServer("http://api.example")),
		Default(WithAPIServer("api.example")),
		Default(WithAPIServer("https://")),
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(%+v): expected an error", c)
		}
	}
	for _, host := range []string{"127.0.0.1", "LOCALHOST", "LocalHost"} {
		if err := Default(WithAPIServer("http://" + host + ":8080")).Validate(); err != nil {
			t.Errorf("loopback http %q: %v", host, err)
		}
	}
	if _, err := RESTConfig(Default(WithAPIServer("http://api.example")), auth.FromClientSecret("a", "b")); err == nil {
		t.Error("RESTConfig accepted an http API server")
	}
	if _, err := RESTConfigForTokenSource(Default(), nil); err == nil {
		t.Error("RESTConfigForTokenSource accepted a nil token source")
	}
}

func TestRESTConfigEndToEnd(t *testing.T) {
	var mu sync.Mutex
	issued := 0
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "http://" + r.Host + "/",
				"token_endpoint": "http://" + r.Host + "/oauth/token",
			})
		case "/oauth/token":
			r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
			_ = r.ParseForm()
			if r.PostForm.Get("client_id") != "id" || r.PostForm.Get("client_secret") != "secret" ||
				r.PostForm.Get("audience") != "https://api.test" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"access_denied"}`))
				return
			}
			mu.Lock()
			issued++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "token_type": "Bearer", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuer.Close()

	var gotAuth string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer api.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})

	cfg := Default(WithIssuer(issuer.URL+"/"), WithAudience("https://api.test"), WithAPIServer(api.URL), WithCAData(caPEM))
	rc, err := RESTConfig(cfg, auth.FromClientSecret("id", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	if rc.Host != api.URL || string(rc.CAData) != string(caPEM) || rc.BearerToken != "" {
		t.Fatalf("unexpected rest.Config: host=%s bearer=%q", rc.Host, rc.BearerToken)
	}
	hc, err := rest.HTTPClientFor(rc)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(api.URL + "/apis")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer abc" || issued != 1 {
		t.Fatalf("Authorization=%q issued=%d", gotAuth, issued)
	}
}

type staticSource string

func (s staticSource) Token() (*oauth2.Token, error) {
	return &oauth2.Token{AccessToken: string(s)}, nil
}

type recordingTransport struct {
	authorization string
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.authorization = req.Header.Get("Authorization")
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestScopedTransport(t *testing.T) {
	for _, tc := range []struct {
		server, target, want string
	}{
		{"https://API.example", "https://api.example:443", "Bearer tok"},
		{"https://api.example:443", "https://API.example", "Bearer tok"},
		{"http://localhost", "http://localhost:80", "Bearer tok"},
		{"http://localhost:80", "http://localhost", "Bearer tok"},
		{"https://[::1]", "https://[::1]:443", "Bearer tok"},
		{"https://api.example:8443", "https://api.example:8443", "Bearer tok"},
		{"https://api.example:8443", "https://api.example", ""},
		{"https://api.example", "https://api.example:80", ""},
		{"http://localhost", "http://localhost:443", ""},
		{"https://api.example", "http://api.example", ""},
		{"https://api.example", "https://other.example:443", ""},
	} {
		t.Run(tc.server+" to "+tc.target, func(t *testing.T) {
			rc, err := RESTConfigForTokenSource(Default(WithAPIServer(tc.server)), staticSource("tok"))
			if err != nil {
				t.Fatal(err)
			}
			rt := &recordingTransport{}
			client := &http.Client{Transport: rc.WrapTransport(rt)}
			resp, err := client.Get(tc.target)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if rt.authorization != tc.want {
				t.Errorf("Authorization = %q, want %q", rt.authorization, tc.want)
			}
		})
	}
}

func TestRESTConfigForTokenSource(t *testing.T) {
	var got string
	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer api.Close()
	rc, err := RESTConfigForTokenSource(Default(WithAPIServer(api.URL)), staticSource("tok"))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rest.HTTPClientFor(rc)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got != "Bearer tok" {
		t.Fatalf("Authorization=%q", got)
	}
}

func TestTokenNotSentToOtherHosts(t *testing.T) {
	var otherAuth atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		otherAuth.Store(r.Header.Get("Authorization"))
	}))
	defer other.Close()
	var apiAuth atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiAuth.Store(r.Header.Get("Authorization"))
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusFound)
	}))
	defer api.Close()

	rc, err := RESTConfigForTokenSource(Default(WithAPIServer(api.URL)), staticSource("tok"))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rest.HTTPClientFor(rc)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(api.URL + "/apis")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := apiAuth.Load(); got != "Bearer tok" {
		t.Fatalf("API server got Authorization %q", got)
	}
	if got := otherAuth.Load(); got != "" {
		t.Fatalf("redirect target got Authorization %q", got)
	}
}

func TestCADataTrustedForIssuer(t *testing.T) {
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":         "https://" + r.Host + "/",
				"token_endpoint": "https://" + r.Host + "/oauth/token",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "abc", "token_type": "Bearer", "expires_in": 3600})
		}
	}))
	defer issuer.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw})

	var gotAuth atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
	}))
	defer api.Close()

	cfg := Default(WithIssuer(issuer.URL+"/"), WithAudience("aud"), WithAPIServer(api.URL), WithCAData(caPEM))
	rc, err := RESTConfig(cfg, auth.FromClientSecret("id", "secret"))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rest.HTTPClientFor(rc)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Get(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := gotAuth.Load(); got != "Bearer abc" {
		t.Fatalf("Authorization=%v", got)
	}

	if _, err := RESTConfig(Default(WithCAData([]byte("not pem"))), auth.FromClientSecret("id", "secret")); err == nil {
		t.Fatal("bad CA data accepted")
	}
}
