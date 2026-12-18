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

package apitypes

import (
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	cloudv1alpha1 "github.com/streamnative/cloud-api-sdk-go/apis/cloud/v1alpha1"
	"github.com/streamnative/cloud-api-sdk-go/internal/roundtrip"
)

// TestGeneratedTypes runs the round trip for every kind in
// openapi/*.json against the Go types in apis/cloud/v1alpha1.
func TestGeneratedTypes(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "openapi", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no OpenAPI files in openapi/")
	}

	gv := cloudv1alpha1.SchemeGroupVersion
	scheme := runtime.NewScheme()
	if err := cloudv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	pkg := reflect.TypeOf(cloudv1alpha1.PulsarCluster{}).PkgPath()
	goKinds := map[string]reflect.Type{}
	for gvk, typ := range scheme.AllKnownTypes() {
		if gvk.GroupVersion() == gv && typ.PkgPath() == pkg {
			goKinds[gvk.Kind] = typ
		}
	}
	if len(goKinds) == 0 {
		t.Fatalf("no kinds registered for %s", gv)
	}

	schemaKinds := map[string]string{}
	spec := &roundtrip.Spec{Defs: map[string]map[string]any{}}
	for _, f := range files {
		s, err := roundtrip.LoadSpec(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for k, v := range s.Defs {
			spec.Defs[k] = v
		}
	}
	for k, v := range spec.Kinds(gv.Group, gv.Version) {
		schemaKinds[k] = v
	}

	for _, p := range roundtrip.CheckKindSets(schemaKinds, goKinds) {
		t.Error(p)
	}

	c := &roundtrip.Checker{
		Spec:    spec,
		Group:   gv.Group,
		Version: gv.Version,
		Own:     func(t reflect.Type) bool { return t.PkgPath() == pkg },
	}
	kinds := make([]string, 0, len(schemaKinds))
	for k := range schemaKinds {
		if _, ok := goKinds[k]; ok {
			kinds = append(kinds, k)
		}
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		t.Run(k, func(t *testing.T) {
			for _, p := range c.Check(k, schemaKinds[k], goKinds[k]) {
				t.Error(p)
			}
		})
	}
	t.Logf("checked %d kinds from %d OpenAPI file(s)", len(kinds), len(files))
}
