// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// jade:ring local

package commandrun

import (
	"bufio"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// Release rehearsal 48017106698 (#25439): the pinned 4.10.0 verifier refused
// every split cilock build, because bc47d8d9117 added _meta.resources and the
// compat shape strips a hand list of newer fields. A hand list is only as good
// as the last author's memory, so this test fills every field the skeleton type
// graph has, builds the compat skeleton, and refuses any key name 4.10.0's
// commandrun package does not spell. The pinned verifier rebuilds the skeleton
// through its own types, so a name it does not know is a key it drops, and a
// skeleton carrying it is refused even with the exact companion in hand.
//
// It compares names, not paths: a new field that reuses an old name elsewhere
// in the tree gets past it. The nightly pinned-verifier test
// (trace_pinned_verifier_linux_amd64_test.go) is the end-to-end judge.

func releasedVerifierKeyNames(t *testing.T) map[string]bool {
	t.Helper()
	f, err := os.Open("testdata/skeleton-keys-v4.10.0.txt")
	require.NoError(t, err)
	defer f.Close()
	names := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			names[line] = true
		}
	}
	require.NoError(t, sc.Err())
	require.Greater(t, len(names), 400, "the key list did not load")
	return names
}

// fillEveryField sets every exported, JSON-visible field reachable from v to a
// non-zero value, so no omitempty hides a field from the skeleton. Maps get one
// entry when their key is a string. A type already on the current path is left
// zero, which ends recursive types.
func fillEveryField(v reflect.Value, onPath map[reflect.Type]bool) {
	t := v.Type()
	if onPath[t] {
		return
	}
	onPath[t] = true
	defer delete(onPath, t)
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(t.Elem()))
		}
		fillEveryField(v.Elem(), onPath)
	case reflect.Struct:
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() || f.Tag.Get("json") == "-" {
				continue
			}
			fillEveryField(v.Field(i), onPath)
		}
	case reflect.Slice:
		s := reflect.MakeSlice(t, 1, 1)
		fillEveryField(s.Index(0), onPath)
		v.Set(s)
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			fillEveryField(v.Index(i), onPath)
		}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return
		}
		m := reflect.MakeMap(t)
		e := reflect.New(t.Elem()).Elem()
		fillEveryField(e, onPath)
		m.SetMapIndex(reflect.ValueOf("k").Convert(t.Key()), e)
		v.Set(m)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	}
}

var jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()

// jsonKeyNames walks decoded JSON beside the type it was encoded from and
// reports every object key a struct field spelled, by path. A map's keys are
// data and a type with its own MarshalJSON is a leaf.
func jsonKeyNames(t reflect.Type, v any, path string, out map[string]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(jsonMarshalerType) {
		return
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := v.(map[string]any)
		if !ok {
			return
		}
		fields := map[string]reflect.Type{}
		collectJSONFields(t, fields)
		for k, child := range obj {
			p := path + "." + k
			out[p] = k
			if ft, ok := fields[k]; ok {
				jsonKeyNames(ft, child, p, out)
			}
		}
	case reflect.Slice, reflect.Array:
		if arr, ok := v.([]any); ok {
			for _, child := range arr {
				jsonKeyNames(t.Elem(), child, path+"[]", out)
			}
		}
	case reflect.Map:
		if obj, ok := v.(map[string]any); ok {
			for _, child := range obj {
				jsonKeyNames(t.Elem(), child, path+".*", out)
			}
		}
	}
}

// collectJSONFields maps each JSON name of t to its field type, flattening
// embedded structs as encoding/json does.
func collectJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectJSONFields(ft, out)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
}

// fullSkeletonKeys is the key names, by path, of the skeleton shape builds
// from a predicate with every field set.
func fullSkeletonKeys(t *testing.T, shape skeletonShape) map[string]string {
	t.Helper()
	var p V02Predicate
	fillEveryField(reflect.ValueOf(&p).Elem(), map[reflect.Type]bool{})
	p.Meta.Version = traceBodyVersionV02
	p.Meta.Trace = nil
	p.Meta.Sections = nil
	body := []byte(`{"_meta":{"version":"v0.2"}}`)
	raw, _, err := MarshalV02WithSections(skeletonBuild(&p, body, shape))
	require.NoError(t, err)
	var doc any
	require.NoError(t, json.Unmarshal(raw, &doc))
	out := map[string]string{}
	jsonKeyNames(reflect.TypeOf(p), doc, "", out)
	require.Greater(t, len(out), 100, "the filled skeleton must carry most of the tree or this proves nothing")
	return out
}

func TestCompatSkeletonCarriesOnlyKeysTheReleasedVerifierKnows(t *testing.T) {
	known := releasedVerifierKeyNames(t)
	var unknown []string
	for path, name := range fullSkeletonKeys(t, skeletonCompat) {
		if !known[name] {
			unknown = append(unknown, path)
		}
	}
	sort.Strings(unknown)
	require.Empty(t, unknown, "the compat skeleton carries keys cilock 4.10.0 cannot rebuild, so the release verify gate refuses it (#25439); strip them in skeletonBuildCounted, the companion keeps them")
}

// A cilock built between bc47d8d9117 and #25439 signed _meta.resources and the
// other newer keys into its compat skeleton. Pushgate and Archivista hold that
// evidence, so a verifier must still read it, and still refuse any change to it.
func TestSkeletonSignedBeforeTheResourcesStripHydrates(t *testing.T) {
	rc := newestFieldsRun(t, false)
	p, err := decodeTraceBody(rc.traceOut.body)
	require.NoError(t, err)
	sk, _, err := MarshalV02WithSections(skeletonBuild(p, rc.traceOut.body, skeletonCompatBefore25439))
	require.NoError(t, err)
	require.NotEqual(t, string(rc.traceOut.skeleton), string(sk), "the shapes must differ or this proves nothing")
	for _, kept := range []string{`"resources"`, `"forkThreadDropped":true`, `"ptraceSeccomp"`} {
		require.Contains(t, string(sk), kept)
	}
	hydrated, err := decodeSkeleton(t, sk).HydrateTrace(rc.traceOut.body)
	require.NoError(t, err)
	require.Equal(t, rc.resources, hydrated.(*CommandRun).resources)
	view, err := decodeSkeleton(t, sk).HydrateTraceView(rc.traceOut.body)
	require.NoError(t, err, "the streaming path accepts the same shapes")
	require.NotEmpty(t, view)

	var m map[string]any
	require.NoError(t, json.Unmarshal(sk, &m))
	m["_meta"].(map[string]any)["resources"].(map[string]any)["wallMs"] = 8
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	d := newSkeletonDecoder()
	require.NoError(t, json.Unmarshal(raw, d))
	_, err = d.HydrateTrace(rc.traceOut.body)
	require.ErrorIs(t, err, attestation.ErrTraceMismatch, "an older shape is another shape to compare, never leniency")
}

// The guard is not vacuous: the shape that keeps every field carries keys the
// released verifier does not know.
func TestNextSkeletonCarriesKeysTheReleasedVerifierDoesNotKnow(t *testing.T) {
	known := releasedVerifierKeyNames(t)
	keys := fullSkeletonKeys(t, skeletonNext)
	require.Equal(t, "resources", keys["._meta.resources"])
	require.False(t, known["resources"])
}
