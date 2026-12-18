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

// Package roundtrip checks that the Go API types and the OpenAPI schema
// shipped with them describe the same JSON.
//
// For each kind it builds a JSON object with every schema field set, decodes
// it into the Go type, encodes it again and compares the two. A schema field
// the Go type drops, a JSON name that differs, or a value that does not
// survive is reported. It then walks the Go type and reports any field the
// schema does not have, including omitempty fields the round trip cannot
// see.
package roundtrip

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
)

// Spec is a parsed OpenAPI document: Swagger 2 "definitions" or OpenAPI 3
// "components.schemas".
type Spec struct {
	Defs map[string]map[string]any
}

// LoadSpec reads an OpenAPI JSON file.
func LoadSpec(path string) (*Spec, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the path is the test's own OpenAPI file
	if err != nil {
		return nil, err
	}
	return ParseSpec(b)
}

// ParseSpec parses an OpenAPI JSON document.
func ParseSpec(b []byte) (*Spec, error) {
	var doc struct {
		Definitions map[string]map[string]any `json:"definitions"`
		Components  struct {
			Schemas map[string]map[string]any `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parse OpenAPI document: %w", err)
	}
	s := &Spec{Defs: map[string]map[string]any{}}
	for k, v := range doc.Definitions {
		s.Defs[k] = v
	}
	for k, v := range doc.Components.Schemas {
		s.Defs[k] = v
	}
	if len(s.Defs) == 0 {
		return nil, fmt.Errorf("OpenAPI document has no definitions or components.schemas")
	}
	return s, nil
}

// Kinds returns the definitions of the kinds in group/version, by kind. A
// definition is a kind if its x-kubernetes-group-version-kind names the
// group and version. If no definition carries that extension, a definition
// is a kind if its name ends in "<version>.<Kind>" and it has apiVersion,
// kind and metadata properties.
func (s *Spec) Kinds(group, version string) map[string]string {
	out := map[string]string{}
	for name, def := range s.Defs {
		if isLibraryDef(name) {
			// Kubernetes types such as DeleteOptions and WatchEvent carry
			// every group's GVK in a server-served spec.
			continue
		}
		gvks, _ := def["x-kubernetes-group-version-kind"].([]any)
		for _, g := range gvks {
			m, _ := g.(map[string]any)
			if m["group"] == group && m["version"] == version {
				if k, ok := m["kind"].(string); ok {
					out[k] = name
				}
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	for name, def := range s.Defs {
		if isLibraryDef(name) {
			continue
		}
		props, _ := def["properties"].(map[string]any)
		if props["apiVersion"] == nil || props["kind"] == nil || props["metadata"] == nil {
			continue
		}
		norm := strings.ReplaceAll(name, "/", ".")
		i := strings.LastIndex(norm, ".")
		if i < 0 || !strings.HasSuffix(norm[:i], "."+version) && norm[:i] != version {
			continue
		}
		out[norm[i+1:]] = name
	}
	return out
}

// isLibraryDef reports whether a definition is a Kubernetes library type.
func isLibraryDef(name string) bool {
	n := strings.ReplaceAll(name, "/", ".")
	return strings.HasPrefix(n, "io.k8s.") || strings.HasPrefix(n, "k8s.io.")
}

// Problem is one difference between a Go type and its schema.
type Problem struct {
	Kind string
	Path string
	Msg  string
}

func (p Problem) String() string {
	if p.Path == "" {
		return fmt.Sprintf("%s: %s", p.Kind, p.Msg)
	}
	return fmt.Sprintf("%s: %s: %s", p.Kind, p.Path, p.Msg)
}

// Checker compares Go types with schema definitions.
type Checker struct {
	Spec *Spec
	// Group and Version are set in apiVersion of the example objects.
	Group, Version string
	// Own reports whether a named Go type belongs to the API package under
	// test. Types it rejects (Kubernetes library types) are not walked.
	Own func(reflect.Type) bool
}

// CheckKindSets reports kinds that are in the schema but not in Go, or in
// Go but not in the schema.
func CheckKindSets(schemaKinds map[string]string, goKinds map[string]reflect.Type) []Problem {
	var ps []Problem
	for k := range schemaKinds {
		if _, ok := goKinds[k]; !ok {
			ps = append(ps, Problem{Kind: k, Msg: "kind is in the OpenAPI schema but has no Go type"})
		}
	}
	for k := range goKinds {
		if _, ok := schemaKinds[k]; !ok {
			ps = append(ps, Problem{Kind: k, Msg: "Go type has no OpenAPI schema"})
		}
	}
	sortProblems(ps)
	return ps
}

// Check runs the round trip and the Go-to-schema walk for one kind.
func (c *Checker) Check(kind, defName string, goType reflect.Type) []Problem {
	var ps []Problem
	add := func(path, format string, args ...any) {
		ps = append(ps, Problem{Kind: kind, Path: path, Msg: fmt.Sprintf(format, args...)})
	}
	def, ok := c.Spec.Defs[defName]
	if !ok {
		add("", "definition %q not found", defName)
		return ps
	}

	ex := &exampler{spec: c.Spec, onError: add}
	v, _ := ex.build(def, "", map[string]int{defName: 1})
	obj, ok := v.(map[string]any)
	if !ok {
		add("", "schema of %s is not an object", defName)
		return ps
	}
	gv := c.Version
	if c.Group != "" {
		gv = c.Group + "/" + c.Version
	}
	obj["apiVersion"], obj["kind"] = gv, kind

	in, err := json.Marshal(obj)
	if err != nil {
		add("", "marshal example: %v", err)
		return ps
	}
	ptr := reflect.New(goType)
	if err := json.Unmarshal(in, ptr.Interface()); err != nil {
		add("", "decode example into %s: %v", goType, err)
		return ps
	}
	outBytes, err := json.Marshal(ptr.Interface())
	if err != nil {
		add("", "encode %s: %v", goType, err)
		return ps
	}
	var want, got any
	_ = json.Unmarshal(in, &want)
	_ = json.Unmarshal(outBytes, &got)
	compare(want, got, "", add)

	w := &walker{spec: c.Spec, own: c.Own, add: add}
	w.walk(goType, def, "", map[reflect.Type]bool{})

	sortProblems(ps)
	return ps
}

func sortProblems(ps []Problem) {
	sort.Slice(ps, func(i, j int) bool { return ps[i].String() < ps[j].String() })
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// skipCompare lists top-level fields whose content belongs to Kubernetes
// library types and is not part of the API under test.
var skipCompare = map[string]bool{"metadata": true}

func compare(want, got any, path string, add func(string, string, ...any)) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			add(path, "object became %s", describe(got))
			return
		}
		for _, k := range sortedKeys(w) {
			p := join(path, k)
			if path == "" && skipCompare[k] {
				continue
			}
			gv, ok := g[k]
			if !ok {
				add(p, "schema field is not in the Go type (missing, or its JSON name differs)")
				continue
			}
			compare(w[k], gv, p, add)
		}
		for _, k := range sortedKeys(g) {
			if _, ok := w[k]; !ok && (path != "" || !skipCompare[k]) {
				add(join(path, k), "Go type writes a field the schema does not have")
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			add(path, "array became %s", describe(got))
			return
		}
		for i := range w {
			compare(w[i], g[i], fmt.Sprintf("%s[%d]", path, i), add)
		}
	default:
		if !reflect.DeepEqual(want, got) {
			add(path, "value %s became %s", describe(want), describe(got))
		}
	}
}

func describe(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// refName returns the definition a schema refers to, directly or through a
// single-element allOf, as openapi-gen writes a ref with a default.
func refName(s map[string]any) string {
	if r, ok := s["$ref"].(string); ok {
		r = strings.TrimPrefix(r, "#/definitions/")
		r = strings.TrimPrefix(r, "#/components/schemas/")
		return r
	}
	if all, ok := s["allOf"].([]any); ok && len(all) == 1 {
		if m, ok := all[0].(map[string]any); ok {
			return refName(m)
		}
	}
	return ""
}

// wellKnown returns example JSON for Kubernetes library types that have
// their own JSON form, keyed by the end of the definition name.
func wellKnown(name string) (any, bool) {
	n := strings.ReplaceAll(name, "/", ".")
	switch {
	case strings.HasSuffix(n, "meta.v1.Time"):
		return "2026-01-02T03:04:05Z", true
	case strings.HasSuffix(n, "meta.v1.MicroTime"):
		return "2026-01-02T03:04:05.000006Z", true
	case strings.HasSuffix(n, "meta.v1.Duration"):
		return "1m0s", true
	case strings.HasSuffix(n, "meta.v1.ObjectMeta"):
		return map[string]any{"name": "example", "namespace": "example"}, true
	case strings.HasSuffix(n, "meta.v1.ListMeta"):
		return map[string]any{"resourceVersion": "1"}, true
	case strings.HasSuffix(n, "resource.Quantity"):
		return "1", true
	case strings.HasSuffix(n, "intstr.IntOrString"):
		return float64(1), true
	case strings.HasSuffix(n, "runtime.RawExtension"):
		return map[string]any{"example": "value"}, true
	}
	return nil, false
}

type exampler struct {
	spec    *Spec
	onError func(string, string, ...any)
}

// maxDepth is how many times a recursive definition is expanded on one path.
const maxDepth = 2

// build returns a JSON value with every field of s set. ok is false when a
// recursive reference was cut, and the caller then leaves the field out.
func (e *exampler) build(s map[string]any, path string, seen map[string]int) (any, bool) {
	if name := refName(s); name != "" {
		if v, ok := wellKnown(name); ok {
			return v, true
		}
		def, ok := e.spec.Defs[name]
		if !ok {
			e.onError(path, "unresolved $ref %q", name)
			return nil, false
		}
		if seen[name] >= maxDepth {
			return nil, false
		}
		seen[name]++
		defer func() { seen[name]-- }()
		return e.build(def, path, seen)
	}
	if enum, ok := s["enum"].([]any); ok && len(enum) > 0 {
		// An empty value would be dropped by omitempty and look missing.
		for _, v := range enum {
			if v != "" {
				return v, true
			}
		}
		return enum[0], true
	}
	if s["x-kubernetes-int-or-string"] == true || s["format"] == "int-or-string" {
		return float64(1), true
	}
	typ, _ := s["type"].(string)
	if typ == "" && s["properties"] != nil {
		typ = "object"
	}
	switch typ {
	case "object":
		obj := map[string]any{}
		props, _ := s["properties"].(map[string]any)
		for _, k := range sortedKeys(props) {
			ps, _ := props[k].(map[string]any)
			if v, ok := e.build(ps, join(path, k), seen); ok {
				obj[k] = v
			}
		}
		if ap, ok := s["additionalProperties"].(map[string]any); ok && len(props) == 0 {
			v, ok := e.build(ap, join(path, "<key>"), seen)
			if !ok {
				return nil, false
			}
			obj["key"] = v
		}
		return obj, true
	case "array":
		items, _ := s["items"].(map[string]any)
		v, ok := e.build(items, path+"[0]", seen)
		if !ok {
			// An empty array would be dropped by omitempty and look missing.
			return nil, false
		}
		return []any{v}, true
	case "string":
		switch s["format"] {
		case "date-time":
			return "2026-01-02T03:04:05Z", true
		case "byte":
			return "AQID", true
		}
		return "example", true
	case "integer":
		return float64(1), true
	case "number":
		return 1.5, true
	case "boolean":
		return true, true
	case "":
		// No type: free-form JSON.
		return map[string]any{}, true
	}
	e.onError(path, "unsupported schema type %q", typ)
	return nil, false
}

type walker struct {
	spec *Spec
	own  func(reflect.Type) bool
	add  func(string, string, ...any)
}

func (w *walker) resolve(s map[string]any) map[string]any {
	for i := 0; i < 32 && s != nil; i++ {
		name := refName(s)
		if name == "" {
			return s
		}
		if _, ok := wellKnown(name); ok {
			return nil
		}
		s = w.spec.Defs[name]
	}
	return s
}

// walk reports Go fields of t that the schema s does not have.
func (w *walker) walk(t reflect.Type, s map[string]any, path string, seen map[reflect.Type]bool) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	s = w.resolve(s)
	if s == nil {
		return
	}
	w.checkKind(t, s, path)
	switch t.Kind() {
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return
		}
		items, _ := s["items"].(map[string]any)
		w.walk(t.Elem(), items, path+"[]", seen)
		return
	case reflect.Map:
		ap, _ := s["additionalProperties"].(map[string]any)
		w.walk(t.Elem(), ap, join(path, "<key>"), seen)
		return
	case reflect.Struct:
	default:
		return
	}
	// An unnamed struct is declared inline in the package under test.
	if w.own != nil && t.Name() != "" && !w.own(t) {
		return
	}
	if seen[t] {
		return
	}
	seen[t] = true
	defer delete(seen, t)

	props, _ := s["properties"].(map[string]any)
	for _, f := range jsonFields(t) {
		p := join(path, f.name)
		ps, ok := props[f.name].(map[string]any)
		if !ok {
			w.add(p, "Go field %s.%s is not in the schema", t.Name(), f.goName)
			continue
		}
		w.walk(f.typ, ps, p, seen)
	}
}

var jsonMarshaler = reflect.TypeOf((*json.Marshaler)(nil)).Elem()

// checkKind reports a Go type whose kind can't hold the schema's type, such
// as a float for an integer or a string for base64 bytes.
func (w *walker) checkKind(t reflect.Type, s map[string]any, path string) {
	if t.Implements(jsonMarshaler) || reflect.PointerTo(t).Implements(jsonMarshaler) {
		return
	}
	if s["x-kubernetes-int-or-string"] == true || s["x-kubernetes-preserve-unknown-fields"] == true {
		return
	}
	typ, _ := s["type"].(string)
	k := t.Kind()
	ok := true
	switch typ {
	case "string":
		if s["format"] == "byte" {
			ok = k == reflect.Slice && t.Elem().Kind() == reflect.Uint8
		} else {
			ok = k == reflect.String
		}
	case "integer":
		ok = k >= reflect.Int && k <= reflect.Uint64
	case "number":
		ok = k == reflect.Float32 || k == reflect.Float64 || (k >= reflect.Int && k <= reflect.Uint64)
	case "boolean":
		ok = k == reflect.Bool
	case "array":
		ok = k == reflect.Slice || k == reflect.Array
	case "object":
		ok = k == reflect.Struct || k == reflect.Map || k == reflect.Interface
	}
	if !ok {
		w.add(path, "Go type %s can't hold schema type %q (format %v)", t, typ, s["format"])
	}
}

type jsonField struct {
	name, goName string
	typ          reflect.Type
}

// jsonFields lists the JSON fields of a struct as encoding/json sees them,
// flattening embedded structs without a JSON name.
func jsonFields(t reflect.Type) []jsonField {
	var out []jsonField
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		ft := f.Type
		if f.Anonymous && name == "" {
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, jsonFields(ft)...)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, jsonField{name: name, goName: f.Name, typ: f.Type})
	}
	return out
}
