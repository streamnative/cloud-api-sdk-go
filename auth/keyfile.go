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

// This file is derived from pkg/auth/client_credentials_provider.go and
// pkg/auth/data_url.go in github.com/streamnative/streamnative-mcp-server
// (Apache-2.0), and has been modified.

package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// KeyFileTypeServiceAccount is the "type" of a StreamNative Cloud service
// account key file.
const KeyFileTypeServiceAccount = "sn_service_account"

// KeyFile holds the client credentials of a service account, as found in the
// JSON key file that StreamNative Cloud issues for it.
//
// String and GoString redact the client secret, so a KeyFile can be printed
// or logged without exposing it.
type KeyFile struct {
	// Type is KeyFileTypeServiceAccount for a service account key file.
	Type string `json:"type"`
	// ClientID is the OAuth2 client ID.
	ClientID string `json:"client_id"`
	// ClientSecret is the OAuth2 client secret.
	ClientSecret string `json:"client_secret"`
	// ClientEmail is the service account's e-mail-style identifier.
	ClientEmail string `json:"client_email"`
}

// String returns a description of the key file with the secret redacted.
func (k KeyFile) String() string {
	return fmt.Sprintf("KeyFile{Type:%q, ClientID:%q, ClientEmail:%q, ClientSecret:%s}",
		k.Type, k.ClientID, k.ClientEmail, redacted(k.ClientSecret))
}

// GoString is like String, for the %#v verb.
func (k KeyFile) GoString() string { return k.String() }

func redacted(s string) string {
	if s == "" {
		return `""`
	}
	return "<redacted>"
}

// Load returns a copy of k, so that a *KeyFile can be used as Credentials.
func (k *KeyFile) Load() (*KeyFile, error) {
	if k == nil {
		return nil, errors.New("auth: key file is nil")
	}
	if k.ClientID == "" || k.ClientSecret == "" {
		return nil, errors.New("auth: key file has an empty client_id or client_secret")
	}
	c := *k
	return &c, nil
}

// ParseKeyFile parses the JSON content of a service account key file. The
// "type" must be KeyFileTypeServiceAccount and client_id and client_secret
// must be set.
func ParseKeyFile(data []byte) (*KeyFile, error) {
	var k KeyFile
	if err := json.Unmarshal(data, &k); err != nil {
		// The JSON error can quote file content, which may include the
		// secret, so it is not wrapped.
		return nil, errors.New("auth: key file is not valid JSON")
	}
	if k.Type != KeyFileTypeServiceAccount {
		return nil, fmt.Errorf("auth: unsupported key file type %q, want %q", k.Type, KeyFileTypeServiceAccount)
	}
	if k.ClientID == "" || k.ClientSecret == "" {
		return nil, errors.New("auth: key file has an empty client_id or client_secret")
	}
	return &k, nil
}

// ReadKeyFile reads and parses a service account key file. ref is one of:
//
//   - a file path, or a path prefixed with "file://";
//   - "data://" followed by the JSON content;
//   - an RFC 2397 data URL ("data:application/json;base64,...").
//
// Errors never quote ref, which may hold the key itself.
func ReadKeyFile(ref string) (*KeyFile, error) {
	var data []byte
	switch {
	case hasPrefixFold(ref, "file://"):
		b, err := readFile(ref[len("file://"):])
		if err != nil {
			return nil, err
		}
		data = b
	case hasPrefixFold(ref, "data://"):
		data = []byte(ref[len("data://"):])
	case hasPrefixFold(ref, "data:"):
		b, err := parseDataURL("data:" + ref[len("data:"):])
		if err != nil {
			return nil, err
		}
		data = b
	case strings.HasPrefix(strings.TrimSpace(ref), "{"):
		return nil, errors.New(`auth: key file reference looks like JSON; pass the content as "data://" followed by the JSON, or use FromKeyFileData`)
	default:
		b, err := readFile(ref)
		if err != nil {
			return nil, err
		}
		data = b
	}
	return ParseKeyFile(data)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// readFile reads a key file. The error leaves out the path: a caller that
// passed the key itself by mistake must not see it echoed in a log.
func readFile(path string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		return nil, fmt.Errorf("auth: read key file: %w", err)
	}
	return b, nil
}

// Credentials supplies the client ID and secret for the client-credentials
// grant. *KeyFile implements it, as do the values returned by FromKeyFile,
// FromKeyFileData and FromClientSecret.
type Credentials interface {
	Load() (*KeyFile, error)
}

type credentialsFunc func() (*KeyFile, error)

func (f credentialsFunc) Load() (*KeyFile, error) { return f() }

// FromKeyFile returns Credentials read from a key file reference; see
// ReadKeyFile for the accepted forms. The file is read when Load is called.
func FromKeyFile(ref string) Credentials {
	return credentialsFunc(func() (*KeyFile, error) { return ReadKeyFile(ref) })
}

// FromKeyFileData returns Credentials parsed from the JSON content of a key
// file.
func FromKeyFileData(data []byte) Credentials {
	b := append([]byte(nil), data...)
	return credentialsFunc(func() (*KeyFile, error) { return ParseKeyFile(b) })
}

// FromClientSecret returns Credentials for a client ID and secret given
// directly, without a key file.
func FromClientSecret(clientID, clientSecret string) Credentials {
	return &KeyFile{Type: KeyFileTypeServiceAccount, ClientID: clientID, ClientSecret: clientSecret}
}

var errDataURLInvalid = errors.New("auth: invalid data URL")

// RFC 2397: data:[<mediatype>][;charset=<charset>][;base64],<data>
var dataURLRegex = regexp.MustCompile(`(?s)^data:(?P<mimetype>[^;,]+)?(;(?P<charset>charset=[^;,]+))?` +
	`(;(?P<base64>base64))?,(?P<data>.+)$`)

func parseDataURL(u string) ([]byte, error) {
	m := dataURLRegex.FindStringSubmatch(u)
	if m == nil {
		return nil, errDataURLInvalid
	}
	data := m[dataURLRegex.SubexpIndex("data")]
	if m[dataURLRegex.SubexpIndex("base64")] == "" {
		return []byte(data), nil
	}
	b, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, errDataURLInvalid
	}
	return b, nil
}
