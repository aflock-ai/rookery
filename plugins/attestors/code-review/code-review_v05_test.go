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

package code_review

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const v05Change = "0b7e1c2a-4d3f-4a6b-9c8d-1e2f3a4b5c6d"

// v05Findings is a review message; findingsDigest must be its sha256.
const v05Findings = "- **Suggestion** - `a.go`, `F` reads only the first page.\n\nDECISION: APPROVED\nSEVERITY: suggestion\n"

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// v0.5: a worker result plus the change the reviewed head belongs to (the
// Change-Id trailer the worker read from the head commit) and the prior signed
// review of that change the reviewer was given (judge
// docs/design/planned/review-severity-stability.md).
func v05(mut func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		m["changeId"] = v05Change
		m["repository"] = "testifysec/judge"
		m["priors"] = []any{map[string]any{"head": strings.Repeat("c", 40), "findingsDigest": strings.Repeat("f", 64)}}
		m["findings"], m["findingsDigest"] = v05Findings, sha256hex(v05Findings)
		if mut != nil {
			mut(m)
		}
	}
}

func TestV05IsOffByDefault(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(v05(nil))), "v0.5 is not enabled")
	assert.ErrorContains(t, New(WithV02(), WithV03(), WithV04()).Load(result(v05(nil))), "v0.5 is not enabled",
		"an older switch does not admit a v0.5 field")
}

func TestV05ResultIsSignedAsV05WithAChangeSubject(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(nil))))
	assert.Equal(t, TypeV05, a.Type())
	assert.Equal(t, v05Change, a.ChangeID)
	assert.Equal(t, []Prior{{Head: strings.Repeat("c", 40), FindingsDigest: strings.Repeat("f", 64)}}, a.Priors)
	head := strings.Repeat("a", 40)
	subjects := a.Subjects()
	require.Len(t, subjects, 2, "the head, and the change a later review of it is found by")
	assert.Equal(t, head, subjects[TypeV05+"/commithash:"+head][cryptoutil.DigestValue{Hash: crypto.SHA1}])
	sum := sha256.Sum256([]byte("testifysec/judge/" + v05Change))
	assert.Equal(t, hex.EncodeToString(sum[:]), subjects["https://aflock.ai/attestations/code-review/v0.5/changeid:testifysec/judge/"+v05Change][cryptoutil.DigestValue{Hash: crypto.SHA256}])
	assert.Equal(t, "testifysec/judge", a.Repository)
}

// The first review of a change has a change and no prior; it is still v0.5,
// so the next review can find it by the change subject.
func TestV05ChangeWithoutPrior(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(func(m map[string]any) { delete(m, "priors") }))))
	assert.Equal(t, TypeV05, a.Type())
	assert.Nil(t, a.Priors)
	assert.Len(t, a.Subjects(), 2)
}

// v0.5 is the newest type present, and every older field still needs its own switch.
func TestV05CarriesOlderFields(t *testing.T) {
	raw := result(v02(v03(v04(v05(nil)))))
	assert.ErrorContains(t, New(WithV05()).Load(raw), "not enabled")
	a := New(WithV02(), WithV03(), WithV04(), WithV05())
	require.NoError(t, a.Load(raw))
	assert.Equal(t, TypeV05, a.Type())
	assert.Len(t, a.Decisions, 2)
}

func TestV05RefusesMalformed(t *testing.T) {
	h, d := strings.Repeat("c", 40), strings.Repeat("f", 64)
	prior := func(head, digest string) []any {
		return []any{map[string]any{"head": head, "findingsDigest": digest}}
	}
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"null change", func(m map[string]any) { m["changeId"] = nil }, "changeId is null"},
		{"null priors", func(m map[string]any) { m["priors"] = nil }, "priors is null"},
		{"empty priors", func(m map[string]any) { m["priors"] = []any{} }, "priors is empty"},
		{"repeated prior", func(m map[string]any) { m["priors"] = append(prior(h, d), prior(h, d)...) }, "listed twice"},
		{"bad change", func(m map[string]any) { m["changeId"] = "not-a-uuid" }, "changeId is not a v4 UUID"},
		{"empty change", func(m map[string]any) { m["changeId"] = ""; delete(m, "priors") }, "changeId is empty"},
		{"null repository", func(m map[string]any) { m["repository"] = nil }, "repository is null"},
		{"empty repository", func(m map[string]any) { m["repository"] = "" }, "repository is empty"},
		{"change without repository", func(m map[string]any) { delete(m, "repository") }, "come together"},
		{"repository without change", func(m map[string]any) { delete(m, "changeId"); delete(m, "priors") }, "come together"},
		{"upper repository", func(m map[string]any) { m["repository"] = "TestifySec/judge" }, "owner/name in lower case"},
		{"no owner", func(m map[string]any) { m["repository"] = "judge" }, "owner/name in lower case"},
		{"nested path", func(m map[string]any) { m["repository"] = "a/b/c" }, "owner/name in lower case"},
		{"upper change", func(m map[string]any) { m["changeId"] = strings.ToUpper(v05Change) }, "changeId is not a v4 UUID"},
		{"priors without change", func(m map[string]any) { delete(m, "changeId"); delete(m, "repository") }, "priors needs changeId"},
		{"short prior head", func(m map[string]any) { m["priors"] = prior("abc", d) }, "priors[0].head is not a 40-hex commit"},
		{"short digest", func(m map[string]any) { m["priors"] = prior(h, "abc") }, "priors[0].findingsDigest is not a 64-hex sha256"},
		{"upper digest", func(m map[string]any) { m["priors"] = prior(h, strings.Repeat("F", 64)) }, "priors[0].findingsDigest is not a 64-hex sha256"},
		{"unknown member", func(m map[string]any) {
			m["priors"] = []any{map[string]any{"head": h, "findingsDigest": d, "text": "x"}}
		}, "unknown field"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := New(WithV03(), WithV05()).Load(result(v05(c.mut)))
			assert.ErrorContains(t, err, c.want)
		})
	}
}

// An explicit empty change is refused with v0.5 off too: it would otherwise
// sign an older predicate that silently dropped the member.
func TestV05EmptyChangeRefusedWithV05Off(t *testing.T) {
	assert.ErrorContains(t, New().Load(result(func(m map[string]any) { m["changeId"] = "" })), "changeId is empty")
}

// A rerun of one head is held to the earlier review of that head, so a prior
// may name the reviewed head itself.
func TestV05PriorMayBeTheSameHead(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(func(m map[string]any) {
		m["priors"] = []any{map[string]any{"head": strings.Repeat("a", 40), "findingsDigest": strings.Repeat("f", 64)}}
	}))))
	assert.Equal(t, strings.Repeat("a", 40), a.Priors[0].Head)
}

// The same Change-Id in another repository is another change: the subject differs.
func TestV05ChangeSubjectIsPerRepository(t *testing.T) {
	assert.NotEqual(t, ChangeSubject("testifysec/judge", v05Change), ChangeSubject("other/judge", v05Change))
}

// A carry review is signed only as v0.3, so a carry naming a change is refused.
func TestV05RefusesCarry(t *testing.T) {
	assert.ErrorContains(t, New(WithV03(), WithV05()).Load(result(carry(v05(nil)))), "not for scope carry")
}

// A person can name the same change as a worker, without claiming its findings.
func TestV05PersonApprovalChange(t *testing.T) {
	named := humanResult(func(m map[string]any) { m["changeId"], m["repository"] = v05Change, "testifysec/judge" })
	a := New(WithV05())
	require.NoError(t, a.Load(named))
	assert.Contains(t, a.Subjects(), ChangeSubject("testifysec/judge", v05Change))
	assert.Error(t, New().Load(named))
	for _, f := range []string{"changeId", "repository", "priors", "findings"} {
		assert.Error(t, New(WithV05()).Load(humanResult(func(m map[string]any) { m[f] = v05Change })))
	}
}

func TestV05Decodes(t *testing.T) {
	factory, ok := attestation.FactoryByType(TypeV05)
	require.True(t, ok, "a v0.5 statement decodes with the code-review attestor")
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(nil))))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	typed := factory()
	require.NoError(t, json.Unmarshal(raw, typed))
	assert.Equal(t, v05Change, typed.(*Attestor).ChangeID)
	require.Len(t, typed.(*Attestor).Priors, 1)
}

// findings is the review message itself, so the next review's lane can hand it
// to the reviewer as the prior; the attestor holds it to findingsDigest.
func withFindings(text string) func(map[string]any) {
	return func(m map[string]any) {
		m["findings"] = text
		m["findingsDigest"] = sha256hex(v05Findings)
	}
}

func TestV05FindingsBoundToTheirDigest(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(withFindings(v05Findings)))))
	assert.Equal(t, v05Findings, a.Findings)
	assert.Equal(t, TypeV05, a.Type())
	out, err := json.Marshal(a)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"findings":`)
}

func TestV05FindingsAloneIsV05(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(withFindings(v05Findings))))
	assert.Equal(t, TypeV05, a.Type())
	assert.Len(t, a.Subjects(), 1, "no change, no change subject")
}

func TestV05RefusesUnboundFindings(t *testing.T) {
	cases := []struct {
		name string
		mut  func(map[string]any)
		want string
	}{
		{"other text", withFindings(v05Findings + "x"), "findings does not hash to findingsDigest"},
		{"empty", func(m map[string]any) { m["findings"] = "" }, "findings is empty"},
		{"null", func(m map[string]any) { m["findings"] = nil }, "findings is null"},
		{"over cap", func(m map[string]any) {
			big := strings.Repeat("x", MaxFindingsBytes+1)
			m["findings"], m["findingsDigest"] = big, sha256hex(big)
		}, "findings is over"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.ErrorContains(t, New(WithV05()).Load(result(v05(c.mut))), c.want)
		})
	}
	assert.ErrorContains(t, New().Load(result(withFindings(v05Findings))), "v0.5 is not enabled")
}

func TestV05ChangeWithoutFindingsIsRefused(t *testing.T) {
	err := New(WithV05()).Load(result(v05(func(m map[string]any) { delete(m, "findings"); m["findingsDigest"] = strings.Repeat("4", 64) })))
	assert.ErrorContains(t, err, "carries its findings")
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(func(m map[string]any) { delete(m, "findings"); m["findingsDigest"] = sha256hex("") }))),
		"an empty message has nothing to carry")
}

// Two sibling reviews raced from one predecessor: the next review carries
// both (Cole, 2026-11-26, the union of siblings).
func TestV05CarriesSiblingPriors(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(v05(func(m map[string]any) {
		m["priors"] = []any{
			map[string]any{"head": strings.Repeat("c", 40), "findingsDigest": strings.Repeat("e", 64)},
			map[string]any{"head": strings.Repeat("c", 40), "findingsDigest": strings.Repeat("f", 64)},
		}
	}))))
	assert.Len(t, a.Priors, 2)
}

// Under v0.5 a review that names no change is still v0.5, with one subject,
// so a gate bound to v0.5 reads it; a person's approval is v0.5 too. Without
// the switch both keep their older types.
func TestV05SwitchSignsEveryNonCarryResultAsV05(t *testing.T) {
	a := New(WithV05())
	require.NoError(t, a.Load(result(nil)))
	assert.Equal(t, TypeV05, a.Type())
	assert.Len(t, a.Subjects(), 1)
	b := New(WithV02(), WithV05())
	require.NoError(t, b.Load(humanResult(func(m map[string]any) {
		m["authors"] = []any{map[string]any{"id": "spiffe://example/agent/1", "kind": "agent", "source": "requester"}}
	})))
	assert.Equal(t, TypeV05, b.Type())
	head := strings.Repeat("a", 40)
	assert.Contains(t, b.Subjects(), TypeV05+"/commithash:"+head)
	c := New()
	require.NoError(t, c.Load(result(nil)))
	assert.Equal(t, Type, c.Type())
}

// A v0.5 review that left generated files out keeps the list in the signed
// predicate, so a gate bound to v0.5 can see it read part of the change
// (judge-reviewed-push v6 refuses a non-empty list). The list still needs the
// v0.3 switch, and without it the review is not signed at all.
func TestV05KeepsTheExcludedList(t *testing.T) {
	raw := result(v03(v05(nil)))
	assert.ErrorContains(t, New(WithV05()).Load(raw), "v0.3 is not enabled")
	a := New(WithV03(), WithV05())
	require.NoError(t, a.Load(raw))
	assert.Equal(t, TypeV05, a.Type())
	out, err := json.Marshal(a)
	require.NoError(t, err)
	var pred struct {
		Excluded []Excluded `json:"excluded"`
	}
	require.NoError(t, json.Unmarshal(out, &pred))
	require.Len(t, pred.Excluded, 2)
	assert.Equal(t, Excluded{Path: "formal/landing-rules/generated/vectors.v2.json", Blob: strings.Repeat("e", 40)}, pred.Excluded[0])
}
