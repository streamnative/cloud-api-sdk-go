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

// Command list-pulsar-clusters lists the Pulsar clusters of an organization.
//
//	cd examples && go run ./list-pulsar-clusters -key-file key.json -org my-org
//
// The key file is a service account key file downloaded from StreamNative
// Cloud. GLOBAL_DEFAULT_ISSUER, GLOBAL_DEFAULT_AUDIENCE and
// GLOBAL_DEFAULT_API_SERVER override the production endpoints.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"text/tabwriter"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/streamnative/cloud-api-sdk-go/auth"
	"github.com/streamnative/cloud-api-sdk-go/clientset/versioned"
	"github.com/streamnative/cloud-api-sdk-go/config"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	keyFile := flag.String("key-file", "", "path to a service account key file")
	org := flag.String("org", "", "organization (the namespace in the Cloud API)")
	flag.Parse()
	if *keyFile == "" || *org == "" {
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

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	list, err := cs.CloudV1alpha1().PulsarClusters(*org).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tINSTANCE\tLOCATION\tCREATED")
	for _, c := range list.Items {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Spec.InstanceName, c.Spec.Location,
			c.CreationTimestamp.Format(time.RFC3339))
	}
	_ = w.Flush()
	return nil
}
