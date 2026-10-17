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

package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #13103: a v0.1 policy decoded leniently, so a misspelled functionary or
// constraint member was dropped and the pin it named was never enforced.

// jsonSeg is one step of a JSON path: a member name, or "{}" for any map
// value, or "[]" for any array element.
type jsonSeg string

// constraintPaths walks the Policy type graph the way encoding/json does and
// returns the path of every functionary and every *Constraint struct, and of
// every struct nested inside one (certConstraint.extensions). It is derived
// from the types, not from constraint_members.go, so a constraint added in a
// new place is enumerated here and has to be refused there.
func constraintPaths(t *testing.T) [][]jsonSeg {
	t.Helper()
	unmarshaler := reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	policyPkg := reflect.TypeOf(Policy{}).PkgPath()
	var out [][]jsonSeg
	var walk func(typ reflect.Type, path []jsonSeg, inConstraint bool, seen map[reflect.Type]bool)
	walk = func(typ reflect.Type, path []jsonSeg, inConstraint bool, seen map[reflect.Type]bool) {
		for typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		// A foreign type with its own decoder (metav1.Time) is a leaf.
		if typ.PkgPath() != policyPkg && reflect.PointerTo(typ).Implements(unmarshaler) {
			return
		}
		switch typ.Kind() {
		case reflect.Map:
			walk(typ.Elem(), append(append([]jsonSeg{}, path...), "{}"), inConstraint, seen)
		case reflect.Slice, reflect.Array:
			if typ.Elem().Kind() == reflect.Uint8 {
				return
			}
			walk(typ.Elem(), append(append([]jsonSeg{}, path...), "[]"), inConstraint, seen)
		case reflect.Struct:
			if seen[typ] {
				return
			}
			seen = cloneSeen(seen)
			seen[typ] = true
			if inConstraint || typ == reflect.TypeOf(Functionary{}) || strings.HasSuffix(typ.Name(), "Constraint") {
				inConstraint = true
				out = append(out, append([]jsonSeg{}, path...))
			}
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				if !f.IsExported() {
					continue
				}
				require.Falsef(t, f.Anonymous, "%s.%s is embedded; teach this walk how encoding/json flattens it", typ, f.Name)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name == "-" {
					continue
				}
				if name == "" {
					name = f.Name
				}
				walk(f.Type, append(append([]jsonSeg{}, path...), jsonSeg(name)), inConstraint, seen)
			}
		}
	}
	walk(reflect.TypeOf(Policy{}), nil, false, map[reflect.Type]bool{})
	return out
}

func cloneSeen(m map[reflect.Type]bool) map[reflect.Type]bool {
	out := make(map[reflect.Type]bool, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func pathString(path []jsonSeg) string {
	parts := make([]string, len(path))
	for i, s := range path {
		parts[i] = string(s)
	}
	return strings.Join(parts, ".")
}

// docAt builds the smallest policy document that places leaf at path.
func docAt(path []jsonSeg, leaf map[string]any) []byte {
	var v any = leaf
	for i := len(path) - 1; i >= 0; i-- {
		switch path[i] {
		case "{}":
			v = map[string]any{"k": v}
		case "[]":
			v = []any{v}
		default:
			v = map[string]any{string(path[i]): v}
		}
	}
	out, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return out
}

func TestConstraintPathsEnumerateEveryKnownConstraint(t *testing.T) {
	got := map[string]bool{}
	for _, p := range constraintPaths(t) {
		got[pathString(p)] = true
	}
	// The walk must see at least these, or it is blind and the sweep below
	// passes vacuously.
	for _, want := range []string{
		"steps.{}.functionaries.[]",
		"steps.{}.functionaries.[].certConstraint",
		"steps.{}.functionaries.[].certConstraint.extensions",
		"steps.{}.timestampConstraint",
		"externalAttestations.{}.functionaries.[]",
		"externalAttestations.{}.functionaries.[].certConstraint",
		"externalAttestations.{}.functionaries.[].certConstraint.extensions",
		"externalAttestations.{}.timestampConstraint",
	} {
		require.Truef(t, got[want], "constraint path %s not enumerated; got %v", want, got)
	}
}

// TestV01RefusesAnUnknownMemberInEveryConstraint is the sweep: for every
// place a constraint struct can appear, a v0.1 policy carrying a member that
// struct does not declare is refused under the enforced hardening, under both
// v0.1 payload types. The same document without the member decodes, so the
// refusal is the member's and nothing else's.
func TestV01RefusesAnUnknownMemberInEveryConstraint(t *testing.T) {
	withHardening(t, EnforcedHardening())
	const member = "zz_misspelled_member"
	for _, path := range constraintPaths(t) {
		for _, typ := range []string{decTypeV01, decTypeLegacyV01} {
			t.Run(typ+"/"+pathString(path), func(t *testing.T) {
				_, err := DecodePolicyEnvelope(typ, docAt(path, map[string]any{}))
				require.NoError(t, err, "control: the document without the member must decode")

				_, err = DecodePolicyEnvelope(typ, docAt(path, map[string]any{member: "x"}))
				require.Error(t, err, "a v0.1 policy dropped %q at %s", member, pathString(path))
				var unknown ErrUnknownConstraintMember
				require.True(t, errors.As(err, &unknown), "refusal is not ErrUnknownConstraintMember: %v", err)
				require.Equal(t, member, unknown.Member)
			})
		}
		// v0.2 already refused it; the v0.1 check must not have weakened that.
		t.Run(decTypeV02+"/"+pathString(path), func(t *testing.T) {
			_, err := DecodePolicyEnvelope(decTypeV02, docAt(path, map[string]any{member: "x"}))
			require.Error(t, err)
		})
	}
}

// TestV01UnknownConstraintMemberWarnsWithoutHardening: with the library's
// zero-value hardening (and cilock --policy-hardening=warn) the policy still
// decodes, as it always has; the member is only logged.
func TestV01UnknownConstraintMemberWarnsWithoutHardening(t *testing.T) {
	withHardening(t, HardeningOptions{})
	for _, path := range constraintPaths(t) {
		_, err := DecodePolicyEnvelope(decTypeV01, docAt(path, map[string]any{"zz_misspelled_member": "x"}))
		require.NoError(t, err, pathString(path))
	}
}

// TestV01RefusesTheGuidesMisspelledRepositoryPin is the reported case: the
// release-gate guide pinned certConstraint.extensions.source_repository_uri.
func TestV01RefusesTheGuidesMisspelledRepositoryPin(t *testing.T) {
	withHardening(t, EnforcedHardening())
	payload := []byte(`{"expires":"2030-01-01T00:00:00Z","steps":{"build":{"name":"build","attestations":[],
		"functionaries":[{"type":"root","certConstraint":{"roots":["fulcio"],"uris":["https://github.com/acme/widget/.github/workflows/build.yml@refs/heads/main"],
		"extensions":{"Issuer":"https://token.actions.githubusercontent.com","source_repository_uri":"https://github.com/acme/widget"}}}]}}}`)
	_, err := DecodePolicyEnvelope(decTypeV01, payload)
	require.Error(t, err)
	var unknown ErrUnknownConstraintMember
	require.True(t, errors.As(err, &unknown), "%v", err)
	require.Equal(t, `step "build" functionary 0`, unknown.Where)
	require.Equal(t, "source_repository_uri", unknown.Member)
	require.Equal(t, "SourceRepositoryURI", unknown.Nearest)
	require.Contains(t, err.Error(), `did you mean "SourceRepositoryURI"?`)

	// encoding/json folds case, so a case-variant spelling IS the field and
	// is enforced: it must keep decoding, and must decode to the pin.
	fixed := []byte(strings.Replace(string(payload), "source_repository_uri", "sourcerepositoryuri", 1))
	p, err := DecodePolicyEnvelope(decTypeV01, fixed)
	require.NoError(t, err)
	require.Equal(t, "https://github.com/acme/widget",
		p.Steps["build"].Functionaries[0].CertConstraint.Extensions.SourceRepositoryURI)
}

// TestV01ChecksEveryOccurrenceOfARepeatedMember: encoding/json merges a member
// repeated under a case-folded spelling into one value, so the unknown member
// in the first occurrence must not hide behind a clean second one.
func TestV01ChecksEveryOccurrenceOfARepeatedMember(t *testing.T) {
	withHardening(t, EnforcedHardening())
	for name, payload := range map[string]string{
		"timestampConstraint":  `{"steps":{"s":{"timestampConstraint":{"maxAge":"1h","max_age":"2h"},"timestampconstraint":{"maxAge":"1h"}}}}`,
		"functionaries":        `{"steps":{"s":{"functionaries":[{"type":"root","public_key_id":"k"}],"Functionaries":[{"type":"root"}]}}}`,
		"steps":                `{"steps":{"s":{"functionaries":[{"type":"root","certConstraint":{"uri":["x"]}}]}},"Steps":{"t":{}}}`,
		"externalAttestations": `{"externalAttestations":{"e":{"timestampConstraint":{"not_after":"2030-01-01T00:00:00Z"}}},"externalattestations":{"f":{}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := DecodePolicyEnvelope(decTypeV01, []byte(payload))
			var unknown ErrUnknownConstraintMember
			require.True(t, errors.As(err, &unknown), "want a refusal, got %v", err)
		})
	}
}

// TestUnknownConstraintMemberObserver: a caller that observes before it
// enforces gets each member it lets through, keyed by the payload digest, and
// nothing when the member is refused.
func TestUnknownConstraintMemberObserver(t *testing.T) {
	type hit struct {
		digest string
		member ErrUnknownConstraintMember
	}
	var hits []hit
	SetUnknownConstraintMemberObserver(func(digest string, m ErrUnknownConstraintMember) {
		hits = append(hits, hit{digest, m})
	})
	t.Cleanup(func() { SetUnknownConstraintMemberObserver(nil) })
	payload := []byte(`{"steps":{"build":{"functionaries":[{"type":"root","certConstraint":{"extensions":{"source_repository_uri":"x"}}}]}}}`)

	withHardening(t, HardeningOptions{})
	_, err := DecodePolicyEnvelope(decTypeV01, payload)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	sum := sha256.Sum256(payload)
	require.Equal(t, hex.EncodeToString(sum[:]), hits[0].digest)
	require.Equal(t, `step "build" functionary 0`, hits[0].member.Where)
	require.Equal(t, "source_repository_uri", hits[0].member.Member)

	withHardening(t, EnforcedHardening())
	_, err = DecodePolicyEnvelope(decTypeV01, payload)
	require.Error(t, err)
	require.Len(t, hits, 1, "a refused member is not also observed")
}
