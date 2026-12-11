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

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: RSA-OAEP in JWE is defined with SHA-1.
	"crypto/sha256"
	"encoding/base64"
	"hash"
	"strings"
	"testing"
)

// encryptJWE builds a compact JWE the way the issuer does, for the test.
func encryptJWE(t *testing.T, pub *rsa.PublicKey, alg, enc string, keyLen int, plaintext []byte) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	hdr := b64([]byte(`{"alg":"` + alg + `","enc":"` + enc + `"}`))
	cek := make([]byte, keyLen)
	iv := make([]byte, 12)
	if _, err := rand.Read(cek); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	h := hash.Hash(sha256.New())
	if alg == "RSA-OAEP" {
		h = sha1.New() //nolint:gosec // G401: required by RSA-OAEP.
	}
	encKey, err := rsa.EncryptOAEP(h, rand.Reader, pub, cek, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, iv, plaintext, []byte(hdr))
	ct, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	return strings.Join([]string{hdr, b64(encKey), b64(iv), b64(ct), b64(tag)}, ".")
}

func TestDecryptJWE(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	want := "example-api-key-token"
	for _, c := range []struct {
		alg, enc string
		keyLen   int
	}{
		{"RSA-OAEP", "A256GCM", 32},
		{"RSA-OAEP-256", "A128GCM", 16},
	} {
		jwe := encryptJWE(t, &priv.PublicKey, c.alg, c.enc, c.keyLen, []byte(want))
		got, err := decryptJWE(jwe, priv)
		if err != nil || string(got) != want {
			t.Fatalf("%s/%s: got %q, %v", c.alg, c.enc, got, err)
		}
		// A tampered protected header fails authentication.
		parts := strings.SplitN(jwe, ".", 2)
		bad := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"`+c.alg+`","enc":"`+c.enc+`","x":1}`)) + "." + parts[1]
		if _, err := decryptJWE(bad, priv); err == nil {
			t.Fatalf("%s/%s: tampered header accepted", c.alg, c.enc)
		}
	}
	for _, bad := range []string{"", "a.b.c", "e30.a.b.c.d"} {
		if _, err := decryptJWE(bad, priv); err == nil {
			t.Fatalf("decryptJWE(%q): expected an error", bad)
		}
	}
}
