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

// Package config holds the StreamNative Cloud API endpoints and builds a
// client-go rest.Config that authenticates with an auth token source.
//
//	cfg, err := config.RESTConfig(config.Default(), auth.FromKeyFile("key.json"))
//	cs, err := versioned.NewForConfig(cfg)
package config

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"k8s.io/client-go/rest"

	"github.com/streamnative/cloud-api-sdk-go/auth"
)

// Production endpoints of the StreamNative Cloud API.
const (
	DefaultIssuer    = "https://auth.streamnative.cloud/"
	DefaultAudience  = "https://api.streamnative.cloud"
	DefaultAPIServer = "https://api.streamnative.cloud"
)

// Environment variables read by FromEnvironment. They are the ones the
// StreamNative Terraform provider reads.
const (
	EnvIssuer    = "GLOBAL_DEFAULT_ISSUER"
	EnvAudience  = "GLOBAL_DEFAULT_AUDIENCE"
	EnvAPIServer = "GLOBAL_DEFAULT_API_SERVER"
)

// Config says where the Cloud API and its token issuer are.
type Config struct {
	// Issuer is the OAuth2 issuer URL. The token endpoint is found by
	// OpenID Connect discovery on it.
	Issuer string
	// Audience is the OAuth2 audience requested for API tokens.
	Audience string
	// APIServer is the URL of the Cloud API server.
	APIServer string
	// CAData is PEM-encoded CA certificates to trust for APIServer. When
	// empty, the system's root CAs are used.
	CAData []byte
}

// Option changes a Config.
type Option func(*Config)

// WithIssuer sets the issuer URL.
func WithIssuer(issuer string) Option { return func(c *Config) { c.Issuer = issuer } }

// WithAudience sets the audience.
func WithAudience(audience string) Option { return func(c *Config) { c.Audience = audience } }

// WithAPIServer sets the API server URL.
func WithAPIServer(server string) Option { return func(c *Config) { c.APIServer = server } }

// WithCAData sets the PEM-encoded CA certificates for the API server.
func WithCAData(pem []byte) Option {
	return func(c *Config) { c.CAData = append([]byte(nil), pem...) }
}

// FromEnvironment overrides the issuer, audience and API server with
// GLOBAL_DEFAULT_ISSUER, GLOBAL_DEFAULT_AUDIENCE and
// GLOBAL_DEFAULT_API_SERVER, each only if it is set and not empty. Nothing is
// read from the environment unless this option is passed.
func FromEnvironment() Option {
	return func(c *Config) {
		if v := os.Getenv(EnvIssuer); v != "" {
			c.Issuer = v
		}
		if v := os.Getenv(EnvAudience); v != "" {
			c.Audience = v
		}
		if v := os.Getenv(EnvAPIServer); v != "" {
			c.APIServer = v
		}
	}
}

// Default returns the production configuration with opts applied in order.
func Default(opts ...Option) Config {
	c := Config{
		Issuer:    DefaultIssuer,
		Audience:  DefaultAudience,
		APIServer: DefaultAPIServer,
	}
	for _, o := range opts {
		o(&c)
	}
	return c
}

// Validate checks that every endpoint is set and that the API server is an
// https URL (http is accepted only for a loopback host).
func (c Config) Validate() error {
	if c.Issuer == "" {
		return errors.New("config: issuer is empty")
	}
	if c.Audience == "" {
		return errors.New("config: audience is empty")
	}
	_, err := c.apiServerURL()
	return err
}

func (c Config) apiServerURL() (*url.URL, error) {
	if c.APIServer == "" {
		return nil, errors.New("config: API server is empty")
	}
	u, err := url.Parse(c.APIServer)
	if err != nil {
		return nil, fmt.Errorf("config: parse API server: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("config: API server %q has no host", c.APIServer)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("config: API server %q must use https", c.APIServer)
		}
	default:
		return nil, fmt.Errorf("config: API server %q must be an https URL", c.APIServer)
	}
	return u, nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RESTConfig returns a rest.Config for c.APIServer whose transport adds a
// bearer token from an auth.ClientCredentials token source built from c and
// creds. opts configure that token source. If c.CAData is set, the token
// source trusts it as well as the system's root CAs, unless opts include
// auth.WithHTTPClient.
func RESTConfig(c Config, creds auth.Credentials, opts ...auth.Option) (*rest.Config, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if len(c.CAData) > 0 {
		hc, err := authHTTPClient(c.CAData)
		if err != nil {
			return nil, err
		}
		// Prepended, so a WithHTTPClient in opts wins.
		opts = append([]auth.Option{auth.WithHTTPClient(hc)}, opts...)
	}
	ts, err := auth.NewClientCredentials(c.Issuer, c.Audience, creds, opts...)
	if err != nil {
		return nil, err
	}
	return RESTConfigForTokenSource(c, ts)
}

func authHTTPClient(caPEM []byte) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("config: CA data has no PEM certificates")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

// RESTConfigForTokenSource is like RESTConfig, with a token source the
// caller supplies. Only c.APIServer and c.CAData are used. If ts implements
// auth.Invalidator, a token the API server rejects with 401 is dropped.
//
// The token is sent only to the API server's scheme and host. A request the
// client is redirected to elsewhere goes without it.
func RESTConfigForTokenSource(c Config, ts oauth2.TokenSource) (*rest.Config, error) {
	server, err := c.apiServerURL()
	if err != nil {
		return nil, err
	}
	if ts == nil {
		return nil, errors.New("config: token source is nil")
	}
	rc := &rest.Config{
		Host:      c.APIServer,
		UserAgent: "cloud-api-sdk-go",
		WrapTransport: func(rt http.RoundTripper) http.RoundTripper {
			return &scopedTransport{
				scheme: server.Scheme,
				host:   normalizedHost(server),
				authed: auth.NewTransport(ts, rt),
				plain:  rt,
			}
		},
	}
	if len(c.CAData) > 0 {
		rc.CAData = append([]byte(nil), c.CAData...)
	}
	return rc, nil
}

func normalizedHost(u *url.URL) string {
	host := strings.ToLower(u.Host)
	switch strings.ToLower(u.Scheme) {
	case "https":
		return strings.TrimSuffix(host, ":443")
	case "http":
		return strings.TrimSuffix(host, ":80")
	default:
		return host
	}
}

// scopedTransport adds the token only to requests for the API server.
type scopedTransport struct {
	scheme, host  string
	authed, plain http.RoundTripper
}

func (t *scopedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.EqualFold(req.URL.Scheme, t.scheme) && normalizedHost(req.URL) == t.host {
		return t.authed.RoundTrip(req)
	}
	return t.plain.RoundTrip(req)
}

// WrappedRoundTripper returns the transport without the token.
func (t *scopedTransport) WrappedRoundTripper() http.RoundTripper { return t.plain }
