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

// Package auth gets OAuth2 access tokens for the StreamNative Cloud API with
// the client-credentials grant, from a service account key file or a client
// ID and secret.
//
// Tokens are kept in memory. The package writes nothing to disk and uses no
// keyring; a program that wants to keep tokens between runs can supply its
// own TokenCache. Secrets and tokens are never logged or put in error
// messages.
//
//	ts, err := auth.NewClientCredentials(issuer, audience, auth.FromKeyFile("key.json"))
//	client := &http.Client{Transport: auth.NewTransport(ts, nil)}
//
// Most programs use config.RESTConfig instead, which does this for a
// Kubernetes-style client.
package auth
