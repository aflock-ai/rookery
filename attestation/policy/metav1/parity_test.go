// jade:ring local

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

package metav1_test

import (
	"encoding/json"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/invopop/jsonschema"
	upstream "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/aflock-ai/rookery/attestation/policy/metav1"
)

// The parity tests run the fork and k8s.io/apimachinery side by side, at the
// apimachinery version this module requires, which UPSTREAM.json pins
// (upstream_pin_test.go).

func parityTimes(t *testing.T) []time.Time {
	t.Helper()
	est := time.FixedZone("EST", -5*3600)
	odd := time.FixedZone("odd", 5*3600+30*60+17)
	times := []time.Time{
		{},
		time.Unix(0, 0),
		time.Unix(0, 0).UTC(),
		time.Date(2026, 10, 20, 13, 51, 6, 0, time.UTC),
		time.Date(2026, 10, 20, 13, 51, 6, 857_000_000, time.UTC),
		time.Date(2026, 10, 20, 8, 51, 6, 1, est),
		time.Date(2026, 3, 8, 2, 30, 0, 0, odd),
		time.Date(1, 1, 1, 0, 0, 0, 1, time.UTC),
		time.Date(1969, 12, 31, 23, 59, 59, 999_999_999, time.UTC),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Now(),
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		times = append(times, time.Unix(r.Int63n(1<<35)-(1<<34), r.Int63n(1e9)).In(time.FixedZone("r", (r.Intn(49)-24)*1800)))
	}
	return times
}

func TestMarshalJSONMatchesUpstream(t *testing.T) {
	for _, tm := range parityTimes(t) {
		want, wantErr := json.Marshal(upstream.NewTime(tm))
		got, gotErr := json.Marshal(metav1.NewTime(tm))
		if string(got) != string(want) || (gotErr == nil) != (wantErr == nil) {
			t.Errorf("Marshal(%v): fork %s (%v), upstream %s (%v)", tm, got, gotErr, want, wantErr)
		}
	}
}

// Policies embed Time by value and *Time with omitempty.
type upstreamDoc struct {
	Expires   upstream.Time  `json:"expires"`
	NotBefore *upstream.Time `json:"notBefore,omitempty"`
}

type forkDoc struct {
	Expires   metav1.Time  `json:"expires"`
	NotBefore *metav1.Time `json:"notBefore,omitempty"`
}

func TestStructRoundTripMatchesUpstream(t *testing.T) {
	for _, tm := range parityTimes(t) {
		u, f := upstream.NewTime(tm), metav1.NewTime(tm)
		for _, ptr := range []bool{false, true} {
			ud, fd := upstreamDoc{Expires: u}, forkDoc{Expires: f}
			if ptr {
				ud.NotBefore, fd.NotBefore = &u, &f
			}
			want, _ := json.Marshal(ud)
			got, _ := json.Marshal(fd)
			if string(got) != string(want) {
				t.Fatalf("Marshal doc(%v, ptr=%v): fork %s, upstream %s", tm, ptr, got, want)
			}
			var ub upstreamDoc
			var fb forkDoc
			uErr, fErr := json.Unmarshal(want, &ub), json.Unmarshal(want, &fb)
			if (uErr == nil) != (fErr == nil) {
				t.Fatalf("Unmarshal %s: fork err %v, upstream err %v", want, fErr, uErr)
			}
			if !sameInstant(fb.Expires.Time, ub.Expires.Time) || (fb.NotBefore == nil) != (ub.NotBefore == nil) {
				t.Fatalf("Unmarshal %s: fork %+v, upstream %+v", want, fb, ub)
			}
		}
	}
}

func TestUnmarshalJSONMatchesUpstream(t *testing.T) {
	fixed := []string{
		`null`, `"null"`, ` null`, `null `, `NULL`, `nul`, `""`, `" "`, `0`, `1700000000`, `true`, `{}`, `[]`,
		`"2026-10-20T13:51:06Z"`, `"2026-10-20T13:51:06.857Z"`, `"2026-10-20T13:51:06.123456789Z"`,
		`"2026-10-20T13:51:06+05:30"`, `"2026-10-20T13:51:06-00:00"`, `"2026-10-20T13:51:06+24:00"`,
		`"2026-10-20t13:51:06z"`, `"2026-10-20 13:51:06Z"`, `"2026-10-20T13:51:06"`, `"2026-10-20"`,
		`"2026-02-30T00:00:00Z"`, `"2026-10-20T24:00:00Z"`, `"0001-01-01T00:00:00Z"`, `"9999-12-31T23:59:59Z"`,
		`"10000-01-01T00:00:00Z"`, `"2026-10-20T13:51:60Z"`, `"2026-10-20T13:51:06Z"`, `"2026-10-20T13:51:06Z" `,
		`"2026-10-20T13:51:06Z"x`, `'2026-10-20T13:51:06Z'`, ``,
	}
	times := parityTimes(t)
	inputs := make([]string, 0, len(fixed)+2*len(times))
	inputs = append(inputs, fixed...)
	for _, tm := range times {
		inputs = append(inputs, `"`+tm.Format(time.RFC3339Nano)+`"`, `"`+tm.Format(time.RFC3339)+`"`)
	}
	for _, in := range inputs {
		var u upstream.Time
		var f metav1.Time
		uErr := u.UnmarshalJSON([]byte(in))
		fErr := f.UnmarshalJSON([]byte(in))
		if (uErr == nil) != (fErr == nil) {
			t.Errorf("UnmarshalJSON(%s): fork err %v, upstream err %v", in, fErr, uErr)
			continue
		}
		if !sameInstant(f.Time, u.Time) {
			t.Errorf("UnmarshalJSON(%s): fork %v, upstream %v", in, f.Time, u.Time)
		}
		// encoding/json drives a different path than a direct call.
		uErr = json.Unmarshal([]byte(in), &u)
		fErr = json.Unmarshal([]byte(in), &f)
		if (uErr == nil) != (fErr == nil) || !sameInstant(f.Time, u.Time) {
			t.Errorf("json.Unmarshal(%s): fork %v (%v), upstream %v (%v)", in, f.Time, fErr, u.Time, uErr)
		}
	}
}

// sameInstant also compares the location, because upstream converts a parsed
// time to Local and a re-marshal goes through UTC().
func sameInstant(a, b time.Time) bool {
	return a.Equal(b) && a.Location().String() == b.Location().String() && a.IsZero() == b.IsZero()
}

func TestComparisonsMatchUpstream(t *testing.T) {
	times := parityTimes(t)[:13]
	for _, a := range times {
		ua, fa := upstream.NewTime(a), metav1.NewTime(a)
		if ua.IsZero() != fa.IsZero() {
			t.Errorf("IsZero(%v) differs", a)
		}
		if !sameInstant(ua.Rfc3339Copy().Time, fa.Rfc3339Copy().Time) {
			t.Errorf("Rfc3339Copy(%v) differs", a)
		}
		for _, b := range times {
			ub, fb := upstream.NewTime(b), metav1.NewTime(b)
			if ua.Before(&ub) != fa.Before(&fb) || ua.Equal(&ub) != fa.Equal(&fb) {
				t.Errorf("Before/Equal(%v, %v) differ", a, b)
			}
		}
		if ua.Before(nil) != fa.Before(nil) || ua.Equal(nil) != fa.Equal(nil) {
			t.Errorf("Before/Equal(%v, nil) differ", a)
		}
		if ua.DeepCopy().Time != fa.DeepCopy().Time {
			t.Errorf("DeepCopy(%v) differs", a)
		}
	}
	var un *upstream.Time
	var fn *metav1.Time
	if un.IsZero() != fn.IsZero() || un.Equal(nil) != fn.Equal(nil) || un.Before(nil) != fn.Before(nil) || (un.DeepCopy() == nil) != (fn.DeepCopy() == nil) {
		t.Error("nil receiver semantics differ")
	}
	for _, b := range times {
		ub, fb := upstream.NewTime(b), metav1.NewTime(b)
		if un.Before(&ub) != fn.Before(&fb) || un.Equal(&ub) != fn.Equal(&fb) {
			t.Errorf("nil.Before/Equal(%v) differ", b)
		}
	}
	if upstream.Unix(1, 2).Time != metav1.Unix(1, 2).Time {
		t.Error("Unix differs")
	}
	loc := time.FixedZone("x", 3600)
	if upstream.Date(2026, 10, 20, 1, 2, 3, 4, loc).Time != metav1.Date(2026, 10, 20, 1, 2, 3, 4, loc).Time {
		t.Error("Date differs")
	}
	var uz upstream.Time
	var fz metav1.Time
	if !reflect.DeepEqual(uz.OpenAPISchemaType(), fz.OpenAPISchemaType()) || uz.OpenAPISchemaFormat() != fz.OpenAPISchemaFormat() {
		t.Error("OpenAPI schema hints differ")
	}
}

// The policy JSON schema is generated by invopop/jsonschema; the fork must
// produce the same schema, $defs name included.
func TestJSONSchemaMatchesUpstream(t *testing.T) {
	type upstreamSchemaDoc struct {
		Expires   upstream.Time  `json:"expires" jsonschema:"title=Expires,description=When"`
		NotBefore *upstream.Time `json:"notBefore,omitempty" jsonschema:"title=Not Before"`
	}
	type forkSchemaDoc struct {
		Expires   metav1.Time  `json:"expires" jsonschema:"title=Expires,description=When"`
		NotBefore *metav1.Time `json:"notBefore,omitempty" jsonschema:"title=Not Before"`
	}
	reflector := func() *jsonschema.Reflector { return &jsonschema.Reflector{} }
	want, err := json.Marshal(reflector().Reflect(&upstreamSchemaDoc{}))
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(reflector().Reflect(&forkSchemaDoc{}))
	if err != nil {
		t.Fatal(err)
	}
	normalize := func(b []byte) string {
		return strings.NewReplacer("forkSchemaDoc", "upstreamSchemaDoc", "fork-schema-doc", "upstream-schema-doc").Replace(string(b))
	}
	if normalize(got) != normalize(want) {
		t.Errorf("schema differs:\nfork     %s\nupstream %s", got, want)
	}
}

// Every method upstream has is either kept with the same signature or named
// here as dropped on purpose. A new upstream method fails this test until
// someone decides which.
func TestMethodSetMatchesUpstreamExceptDropped(t *testing.T) {
	dropped := map[string]bool{
		// CBOR, query-parameter and unstructured encodings (time.go).
		"MarshalCBOR":             true,
		"UnmarshalCBOR":           true,
		"MarshalQueryParameter":   true,
		"UnmarshalQueryParameter": true,
		"ToUnstructured":          true,
		// protobuf encoding (time_proto.go).
		"ProtoTime":            true,
		"Marshal":              true,
		"MarshalTo":            true,
		"MarshalToSizedBuffer": true,
		"Unmarshal":            true,
		"Size":                 true,
		"Reset":                true,
		// kube-openapi model name and randfill fuzzing.
		"OpenAPIModelName": true,
		"RandFill":         true,
	}
	methods := func(t reflect.Type, pkg string) map[string]string {
		out := map[string]string{}
		for i := 0; i < t.NumMethod(); i++ {
			m := t.Method(i)
			out[m.Name] = strings.ReplaceAll(m.Type.String(), pkg+".Time", "Time")
		}
		return out
	}
	up := methods(reflect.TypeOf(&upstream.Time{}), "v1")
	fork := methods(reflect.TypeOf(&metav1.Time{}), "metav1")
	var problems []string
	for name, sig := range up {
		if dropped[name] {
			if _, ok := fork[name]; ok && !promotedFromTime(name) {
				problems = append(problems, "fork keeps dropped method "+name)
			}
			continue
		}
		if fork[name] != sig {
			problems = append(problems, name+": fork "+fork[name]+", upstream "+sig)
		}
	}
	for name := range fork {
		if _, ok := up[name]; !ok {
			problems = append(problems, "fork adds method "+name)
		}
	}
	sort.Strings(problems)
	if len(problems) > 0 {
		t.Errorf("method sets differ:\n  %s", strings.Join(problems, "\n  "))
	}
}

// promotedFromTime reports a method the embedded time.Time supplies, which
// both types have whether or not upstream overrides it.
func promotedFromTime(name string) bool {
	_, ok := reflect.TypeOf(&time.Time{}).MethodByName(name)
	return ok
}
