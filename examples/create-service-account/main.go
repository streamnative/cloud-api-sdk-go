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

// Command create-service-account creates a service account and an API key
// for it on a Pulsar instance, and decrypts the issued key.
//
//	cd examples && go run ./create-service-account -key-file key.json -org my-org \
//	    -instance my-instance -service-account ci-bot -apikey ci-bot-key
//
// New objects are made with Create. Changes to an existing object use Patch
// with a JSON merge patch, not Update: the patch sends only the fields it
// changes, so it never clears fields that a newer server has and this SDK
// version does not know about. Update would.
//
// The API key is issued encrypted to a public key sent in the request. The
// private key is generated here and kept in memory; the key is decrypted and
// printed only with -print-token.
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: RSA-OAEP in JWE (RFC 7518) is defined with SHA-1.
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"hash"
	"log"
	"os"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"

	cloudv1alpha1 "github.com/streamnative/cloud-api-sdk-go/apis/cloud/v1alpha1"
	"github.com/streamnative/cloud-api-sdk-go/auth"
	"github.com/streamnative/cloud-api-sdk-go/clientset/versioned"
	"github.com/streamnative/cloud-api-sdk-go/config"
)

// managedByLabel marks the service account as made by this example.
const managedByLabel = "app.kubernetes.io/managed-by"

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	keyFile := flag.String("key-file", "", "path to a service account key file")
	org := flag.String("org", "", "organization (the namespace in the Cloud API)")
	instance := flag.String("instance", "", "Pulsar instance the API key is for")
	saName := flag.String("service-account", "", "name of the service account to create")
	keyName := flag.String("apikey", "", "name of the API key to create; must not exist yet")
	printToken := flag.Bool("print-token", false, "print the decrypted API key to stdout")
	flag.Parse()
	if *keyFile == "" || *org == "" || *instance == "" || *saName == "" || *keyName == "" {
		flag.Usage()
		os.Exit(2)
	}

	cfg, err := config.RESTConfig(config.Default(config.FromEnvironment()), auth.FromKeyFile(*keyFile))
	if err != nil {
		return err
	}
	cs, err := versioned.NewForConfig(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cloud := cs.CloudV1alpha1()

	// Create the service account, or use it if it exists.
	sa := &cloudv1alpha1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: *saName, Namespace: *org}}
	if _, err := cloud.ServiceAccounts(*org).Create(ctx, sa, metav1.CreateOptions{}); err == nil {
		fmt.Printf("service account %s/%s created\n", *org, *saName)
	} else if !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create service account: %w", err)
	}

	// Change it with a merge patch, which touches only the label it names.
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"labels": map[string]string{managedByLabel: "cloud-api-sdk-go-example"}},
	})
	if err != nil {
		return err
	}
	if _, err := cloud.ServiceAccounts(*org).Patch(ctx, *saName, types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch service account: %w", err)
	}
	fmt.Printf("service account %s/%s labelled\n", *org, *saName)

	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// An API key is issued once, encrypted to the key in its spec.
	key := &cloudv1alpha1.APIKey{
		ObjectMeta: metav1.ObjectMeta{Name: *keyName, Namespace: *org},
		Spec: cloudv1alpha1.APIKeySpec{
			InstanceName:       *instance,
			ServiceAccountName: *saName,
			Description:        "created by the cloud-api-sdk-go example",
			EncryptionKey:      &cloudv1alpha1.EncryptionKey{PEM: string(pubPEM)},
		},
	}
	if _, err := cloud.APIKeys(*org).Create(ctx, key, metav1.CreateOptions{}); apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("API key %s/%s already exists; choose another name", *org, *keyName)
	} else if err != nil {
		return fmt.Errorf("create API key: %w", err)
	}
	fmt.Printf("API key %s/%s requested\n", *org, *keyName)

	var jwe string
	err = wait.PollUntilContextCancel(ctx, 2*time.Second, true, func(ctx context.Context) (bool, error) {
		k, err := cloud.APIKeys(*org).Get(ctx, *keyName, metav1.GetOptions{})
		if err != nil {
			// Keep waiting through transient errors; the context bounds
			// the wait.
			log.Printf("get API key: %v", err)
			return false, nil
		}
		for _, failed := range []string{"Revoked", "Expired"} {
			if meta.IsStatusConditionTrue(k.Status.Conditions, failed) {
				return false, fmt.Errorf("API key is %s", strings.ToLower(failed))
			}
		}
		if !meta.IsStatusConditionTrue(k.Status.Conditions, "Issued") {
			return false, nil
		}
		if k.Status.EncryptedToken == nil || k.Status.EncryptedToken.JWE == nil {
			return false, errors.New("API key is issued but has no encrypted token")
		}
		jwe = *k.Status.EncryptedToken.JWE
		return true, nil
	})
	if err != nil {
		return fmt.Errorf("wait for the API key to be issued: %v", err)
	}
	token, err := decryptJWE(jwe, priv)
	if err != nil {
		return fmt.Errorf("decrypt API key: %v", err)
	}
	fmt.Printf("API key %s/%s issued (%d bytes)\n", *org, *keyName, len(token))
	if *printToken {
		fmt.Println(string(token))
	}
	return nil
}

// decryptJWE decrypts a JWE in compact serialization (RFC 7516) with
// RSA-OAEP or RSA-OAEP-256 key encryption and AES-GCM content encryption.
func decryptJWE(compact string, priv *rsa.PrivateKey) ([]byte, error) {
	parts := strings.Split(compact, ".")
	if len(parts) != 5 {
		return nil, errors.New("not a compact JWE")
	}
	dec := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
	hdrJSON, err := dec(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var hdr struct {
		Alg  string   `json:"alg"`
		Enc  string   `json:"enc"`
		Zip  string   `json:"zip"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if hdr.Zip != "" || len(hdr.Crit) > 0 {
		return nil, errors.New("unsupported JWE header (zip or crit)")
	}
	var h hash.Hash
	switch hdr.Alg {
	case "RSA-OAEP":
		h = sha1.New() //nolint:gosec // G401: required by the RSA-OAEP algorithm.
	case "RSA-OAEP-256":
		h = sha256.New()
	default:
		return nil, fmt.Errorf("unsupported alg %q", hdr.Alg)
	}
	keyLen := map[string]int{"A128GCM": 16, "A192GCM": 24, "A256GCM": 32}[hdr.Enc]
	if keyLen == 0 {
		return nil, fmt.Errorf("unsupported enc %q", hdr.Enc)
	}
	encKey, err := dec(parts[1])
	if err != nil {
		return nil, fmt.Errorf("encrypted key: %w", err)
	}
	cek, err := rsa.DecryptOAEP(h, nil, priv, encKey, nil)
	if err != nil {
		return nil, fmt.Errorf("unwrap content key: %w", err)
	}
	if len(cek) != keyLen {
		return nil, fmt.Errorf("content key is %d bytes, want %d", len(cek), keyLen)
	}
	iv, err := dec(parts[2])
	if err != nil || len(iv) != 12 {
		return nil, errors.New("iv must be 96 bits")
	}
	ct, err := dec(parts[3])
	if err != nil {
		return nil, fmt.Errorf("ciphertext: %w", err)
	}
	tag, err := dec(parts[4])
	if err != nil || len(tag) != 16 {
		return nil, errors.New("tag must be 128 bits")
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The additional authenticated data is the encoded protected header.
	return gcm.Open(nil, iv, append(ct, tag...), []byte(parts[0]))
}
