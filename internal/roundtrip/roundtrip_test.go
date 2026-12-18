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

package roundtrip

import (
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Fixture types, in the shape the generated API types have.

type Widget struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              WidgetSpec   `json:"spec,omitempty"`
	Status            WidgetStatus `json:"status,omitempty"`
}

type WidgetSpec struct {
	Size     resource.Quantity  `json:"size"`
	Port     intstr.IntOrString `json:"port,omitempty"`
	Labels   map[string]string  `json:"labels,omitempty"`
	Parts    []Part             `json:"parts,omitempty"`
	Mode     Mode               `json:"mode,omitempty"`
	Enabled  *bool              `json:"enabled,omitempty"`
	Ratio    float64            `json:"ratio,omitempty"`
	Child    *WidgetSpec        `json:"child,omitempty"`
	Internal string             `json:"-"`
	// A Kubernetes library type, as the generated types use.
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

type Mode string

type Part struct {
	Name  string `json:"name"`
	Count int32  `json:"count,omitempty"`
}

type WidgetStatus struct {
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	Updated    metav1.Time        `json:"updated,omitempty"`
}

const widgetSchema = `{
  "definitions": {
    "example.v1alpha1.Widget": {
      "type": "object",
      "x-kubernetes-group-version-kind": [{"group": "example.test", "kind": "Widget", "version": "v1alpha1"}],
      "properties": {
        "apiVersion": {"type": "string"},
        "kind": {"type": "string"},
        "metadata": {"default": {}, "allOf": [{"$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta"}]},
        "spec": {"$ref": "#/definitions/example.v1alpha1.WidgetSpec"},
        "status": {"$ref": "#/definitions/example.v1alpha1.WidgetStatus"}
      }
    },
    "example.v1alpha1.WidgetSpec": {
      "type": "object",
      "required": ["size"],
      "properties": {
        "size": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.api.resource.Quantity"},
        "port": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.util.intstr.IntOrString"},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
        "parts": {"type": "array", "items": {"$ref": "#/definitions/example.v1alpha1.Part"}},
        "mode": {"type": "string", "enum": ["Fast", "Slow"]},
        "enabled": {"type": "boolean"},
        "ratio": {"type": "number", "format": "double"},
        "child": {"$ref": "#/definitions/example.v1alpha1.WidgetSpec"},
        "tolerations": {"type": "array", "items": {"$ref": "#/definitions/io.k8s.api.core.v1.Toleration"}}
      }
    },
    "example.v1alpha1.Part": {
      "type": "object",
      "properties": {
        "name": {"type": "string"},
        "count": {"type": "integer", "format": "int32"}
      }
    },
    "example.v1alpha1.WidgetStatus": {
      "type": "object",
      "properties": {
        "conditions": {"type": "array", "items": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.Condition"}},
        "updated": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.Time"}
      }
    },
    "io.k8s.api.core.v1.Toleration": {
      "type": "object",
      "properties": {
        "key": {"type": "string"},
        "operator": {"type": "string"},
        "value": {"type": "string"},
        "effect": {"type": "string"},
        "tolerationSeconds": {"type": "integer", "format": "int64"}
      }
    },
    "io.k8s.apimachinery.pkg.apis.meta.v1.Condition": {
      "type": "object",
      "properties": {
        "type": {"type": "string"},
        "status": {"type": "string"},
        "observedGeneration": {"type": "integer", "format": "int64"},
        "lastTransitionTime": {"$ref": "#/definitions/io.k8s.apimachinery.pkg.apis.meta.v1.Time"},
        "reason": {"type": "string"},
        "message": {"type": "string"}
      }
    }
  }
}`

var fixturePkg = reflect.TypeOf(Widget{}).PkgPath()

func ownFixture(t reflect.Type) bool { return t.PkgPath() == fixturePkg }

func check(t *testing.T, schema string, goType reflect.Type) []string {
	t.Helper()
	spec, err := ParseSpec([]byte(schema))
	if err != nil {
		t.Fatal(err)
	}
	kinds := spec.Kinds("example.test", "v1alpha1")
	def, ok := kinds["Widget"]
	if !ok {
		t.Fatalf("Widget not found in kinds %v", kinds)
	}
	c := &Checker{Spec: spec, Group: "example.test", Version: "v1alpha1", Own: ownFixture}
	var out []string
	for _, p := range c.Check("Widget", def, goType) {
		out = append(out, p.String())
	}
	return out
}

func TestMatchingTypesPass(t *testing.T) {
	if ps := check(t, widgetSchema, reflect.TypeOf(Widget{})); len(ps) != 0 {
		t.Fatalf("unexpected problems:\n%s", strings.Join(ps, "\n"))
	}
}

func TestOpenAPI3AndFallbackKinds(t *testing.T) {
	s := strings.Replace(widgetSchema, `"definitions"`, `"components": {"schemas"`, 1) + "}"
	s = strings.ReplaceAll(s, "#/definitions/", "#/components/schemas/")
	s = strings.Replace(s, `"x-kubernetes-group-version-kind": [{"group": "example.test", "kind": "Widget", "version": "v1alpha1"}],`, "", 1)
	if ps := check(t, s, reflect.TypeOf(Widget{})); len(ps) != 0 {
		t.Fatalf("unexpected problems:\n%s", strings.Join(ps, "\n"))
	}
}

// Each mismatch is a Go type that differs from widgetSchema in one way.

type MissingField struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              struct {
		Size   resource.Quantity  `json:"size"`
		Port   intstr.IntOrString `json:"port,omitempty"`
		Labels map[string]string  `json:"labels,omitempty"`
		Parts  []Part             `json:"parts,omitempty"`
		Mode   Mode               `json:"mode,omitempty"`
		// Enabled is missing.
		Ratio float64     `json:"ratio,omitempty"`
		Child *WidgetSpec `json:"child,omitempty"`
	} `json:"spec,omitempty"`
	Status WidgetStatus `json:"status,omitempty"`
}

type RenamedField struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              WidgetSpec `json:"spec,omitempty"`
	Status            struct {
		Conditions []metav1.Condition `json:"conditions,omitempty"`
		Updated    metav1.Time        `json:"lastUpdated,omitempty"`
	} `json:"status,omitempty"`
}

type ExtraOmitemptyField struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              WidgetSpec `json:"spec,omitempty"`
	Status            struct {
		Conditions []metav1.Condition `json:"conditions,omitempty"`
		Updated    metav1.Time        `json:"updated,omitempty"`
		Secret     string             `json:"secret,omitempty"`
	} `json:"status,omitempty"`
}

type ExtraNestedField struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              struct {
		Size  resource.Quantity `json:"size"`
		Parts []struct {
			Name  string `json:"name"`
			Count int32  `json:"count,omitempty"`
			Extra int32  `json:"extra"`
		} `json:"parts,omitempty"`
	} `json:"spec,omitempty"`
}

type WrongType struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              struct {
		Size resource.Quantity `json:"size"`
		Mode int               `json:"mode,omitempty"`
	} `json:"spec,omitempty"`
}

func TestMismatchesAreReported(t *testing.T) {
	cases := []struct {
		name string
		typ  reflect.Type
		want []string
	}{
		{"missing field", reflect.TypeOf(MissingField{}), []string{"spec.enabled: schema field is not in the Go type"}},
		{"renamed field", reflect.TypeOf(RenamedField{}), []string{
			"status.updated: schema field is not in the Go type",
			"status.lastUpdated: Go field",
		}},
		{"extra omitempty field", reflect.TypeOf(ExtraOmitemptyField{}), []string{"status.secret: Go field"}},
		{"extra nested field", reflect.TypeOf(ExtraNestedField{}), []string{
			"spec.parts[0].extra: Go type writes a field the schema does not have",
			"spec.parts[].extra: Go field",
		}},
		{"wrong type", reflect.TypeOf(WrongType{}), []string{"decode example"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ps := check(t, widgetSchema, c.typ)
			all := strings.Join(ps, "\n")
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("want a problem containing %q, got:\n%s", w, all)
				}
			}
		})
	}
}

func TestCheckKindSets(t *testing.T) {
	ps := CheckKindSets(
		map[string]string{"Widget": "w", "Gadget": "g"},
		map[string]reflect.Type{"Widget": reflect.TypeOf(Widget{}), "Gizmo": reflect.TypeOf(Part{})},
	)
	if len(ps) != 2 || !strings.Contains(ps[0].String(), "Gadget") || !strings.Contains(ps[1].String(), "Gizmo") {
		t.Fatalf("got %v", ps)
	}
}

func TestUnresolvedRef(t *testing.T) {
	s := strings.Replace(widgetSchema, `"#/definitions/example.v1alpha1.Part"`, `"#/definitions/example.v1alpha1.Missing"`, 1)
	ps := strings.Join(check(t, s, reflect.TypeOf(Widget{})), "\n")
	if !strings.Contains(ps, "unresolved $ref") {
		t.Fatalf("got:\n%s", ps)
	}
}

type FloatForInteger struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              struct {
		Size  resource.Quantity `json:"size"`
		Parts []struct {
			Name  string  `json:"name"`
			Count float64 `json:"count,omitempty"`
		} `json:"parts,omitempty"`
	} `json:"spec,omitempty"`
}

func TestKindMismatchIsReported(t *testing.T) {
	all := strings.Join(check(t, widgetSchema, reflect.TypeOf(FloatForInteger{})), "\n")
	if !strings.Contains(all, `spec.parts[].count: Go type float64 can't hold schema type "integer"`) {
		t.Fatalf("got:\n%s", all)
	}
}

func TestEmptyEnumValueSkipped(t *testing.T) {
	s := strings.Replace(widgetSchema, `"enum": ["Fast", "Slow"]`, `"enum": ["", "Fast"]`, 1)
	if ps := check(t, s, reflect.TypeOf(Widget{})); len(ps) != 0 {
		t.Fatalf("unexpected problems:\n%s", strings.Join(ps, "\n"))
	}
}

func TestLibraryDefinitionsAreNotKinds(t *testing.T) {
	s := strings.Replace(widgetSchema, `"definitions": {`, `"definitions": {
    "io.k8s.apimachinery.pkg.apis.meta.v1.DeleteOptions": {
      "type": "object",
      "x-kubernetes-group-version-kind": [{"group": "example.test", "kind": "DeleteOptions", "version": "v1alpha1"}],
      "properties": {"apiVersion": {"type": "string"}, "kind": {"type": "string"}}
    },`, 1)
	spec, err := ParseSpec([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := spec.Kinds("example.test", "v1alpha1")["DeleteOptions"]; ok {
		t.Fatal("DeleteOptions was taken as a kind")
	}
}
