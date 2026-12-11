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
	"errors"
	"net/http"

	"golang.org/x/oauth2"
)

// Invalidator is implemented by token sources that can drop a token the
// server rejected. *ClientCredentials implements it.
type Invalidator interface {
	Invalidate(accessToken string)
}

// NewTransport returns an http.RoundTripper that adds an
// "Authorization: Bearer" header from src to each request and sends it with
// base (http.DefaultTransport if nil). If the response is 401 and src
// implements Invalidator, the token is invalidated so the next request gets
// a new one. The request is not retried.
//
// The token goes on every request the transport sends, whatever its host.
// Use it only for requests to the API server; config.RESTConfig does this
// and leaves redirects to other hosts without the token.
func NewTransport(src oauth2.TokenSource, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &transport{src: src, base: base}
}

type contextTokenSource interface {
	TokenContext(ctx context.Context) (*oauth2.Token, error)
}

type transport struct {
	src  oauth2.TokenSource
	base http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	closeBody := func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	if t.src == nil {
		closeBody()
		return nil, errors.New("auth: transport has no token source")
	}
	var tok *oauth2.Token
	var err error
	if cs, ok := t.src.(contextTokenSource); ok {
		tok, err = cs.TokenContext(req.Context())
	} else {
		tok, err = t.src.Token()
	}
	if err != nil {
		closeBody()
		return nil, err
	}
	r := req.Clone(req.Context())
	tok.SetAuthHeader(r)
	resp, err := t.base.RoundTrip(r)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		if inv, ok := t.src.(Invalidator); ok {
			inv.Invalidate(tok.AccessToken)
		}
	}
	return resp, err
}

// WrappedRoundTripper returns the base transport, so client-go can see
// through this one.
func (t *transport) WrappedRoundTripper() http.RoundTripper { return t.base }
