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

// This file is derived from pkg/auth/authorization_tokenretriever.go and
// pkg/auth/oidc_endpoint_provider.go in
// github.com/streamnative/streamnative-mcp-server (Apache-2.0), and has been
// modified.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// maxResponseBytes caps how much of a discovery or token response is read.
const maxResponseBytes = 1 << 20

// TokenError is an OAuth2 error response from the token endpoint
// (RFC 6749, section 5.2).
type TokenError struct {
	// StatusCode is the HTTP status of the response.
	StatusCode int
	// Code is the "error" field, such as "invalid_client".
	Code string
	// Description is the "error_description" field, if any.
	Description string
}

func (e *TokenError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("auth: token endpoint returned %d: %s (%s)", e.StatusCode, e.Code, e.Description)
	}
	return fmt.Sprintf("auth: token endpoint returned %d: %s", e.StatusCode, e.Code)
}

// checkURL refuses a URL that would send credentials in clear text. http is
// allowed only for loopback hosts, for local testing.
func checkURL(what, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("auth: parse %s: %w", what, err)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) {
			return nil, fmt.Errorf("auth: %s %q must use https", what, raw)
		}
	default:
		return nil, fmt.Errorf("auth: %s %q must be an https URL", what, raw)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("auth: %s %q has no host", what, raw)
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

// discoverTokenEndpoint reads the token endpoint from the issuer's OpenID
// Connect discovery document.
func discoverTokenEndpoint(ctx context.Context, client *http.Client, issuer string) (string, error) {
	u, err := checkURL("issuer", issuer)
	if err != nil {
		return "", err
	}
	u.Path = path.Join(u.Path, ".well-known/openid-configuration")
	// The issuer is the caller's configuration, checked by checkURL.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil) //nolint:gosec // G704

	if err != nil {
		return "", fmt.Errorf("auth: build discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req) //nolint:gosec // G704: see above.
	if err != nil {
		return "", fmt.Errorf("auth: get %s: %w", u.String(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("auth: get %s: status %d", u.String(), resp.StatusCode)
	}
	var doc struct {
		Issuer        string `json:"issuer"`
		TokenEndpoint string `json:"token_endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&doc); err != nil {
		return "", fmt.Errorf("auth: decode %s: %w", u.String(), err)
	}
	// OpenID Connect Discovery 1.0, section 4.3: the document must name the
	// issuer it was fetched for. A trailing slash is not significant here.
	if strings.TrimRight(doc.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return "", fmt.Errorf("auth: %s names issuer %q, want %q", u.String(), doc.Issuer, issuer)
	}
	if doc.TokenEndpoint == "" {
		return "", fmt.Errorf("auth: %s has no token_endpoint", u.String())
	}
	if _, err := checkURL("token endpoint", doc.TokenEndpoint); err != nil {
		return "", err
	}
	return doc.TokenEndpoint, nil
}

// exchangeClientCredentials runs the client-credentials grant. The client ID,
// secret and audience go in the form body, as the StreamNative Cloud issuer
// expects.
func exchangeClientCredentials(ctx context.Context, client *http.Client, tokenURL string,
	key *KeyFile, audience string, now time.Time) (*oauth2.Token, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", key.ClientID)
	form.Set("client_secret", key.ClientSecret)
	form.Set("audience", audience)
	// tokenURL comes from the caller or the issuer's discovery document and
	// has passed checkURL.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, //nolint:gosec // G704
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("auth: build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req) //nolint:gosec // G704: see above.
	if err != nil {
		// *url.Error quotes only the URL, not the body, so the secret
		// does not appear in the message.
		return nil, fmt.Errorf("auth: token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body := io.LimitReader(resp.Body, maxResponseBytes)

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		te := &TokenError{StatusCode: resp.StatusCode, Code: http.StatusText(resp.StatusCode)}
		if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "application/json" {
			var er struct {
				Error            string `json:"error"`
				ErrorDescription string `json:"error_description"`
			}
			if json.NewDecoder(body).Decode(&er) == nil && er.Error != "" {
				te.Code, te.Description = er.Error, er.ErrorDescription
			}
		}
		return nil, te
	}

	var tr struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(body).Decode(&tr); err != nil {
		return nil, errors.New("auth: token response is not valid JSON")
	}
	if tr.AccessToken == "" {
		return nil, errors.New("auth: token response has no access_token")
	}
	if tr.TokenType != "" && !strings.EqualFold(tr.TokenType, "bearer") {
		return nil, fmt.Errorf("auth: unsupported token_type %q", tr.TokenType)
	}
	tok := &oauth2.Token{AccessToken: tr.AccessToken, TokenType: "Bearer"}
	if tr.ExpiresIn > 0 {
		tok.Expiry = now.Add(time.Duration(tr.ExpiresIn) * time.Second)
	}
	return tok, nil
}
