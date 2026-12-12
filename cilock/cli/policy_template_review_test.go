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

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/stretchr/testify/require"
)

// The review goal (policy_template_review.go): a signed code review with
// Pushgate's diff identity on, a reviewer the author names, and the pusher
// read from the push-metadata step.

func TestTemplateReviewGoalWritesTheReviewExternalAndThePushStep(t *testing.T) {
	sandboxCredentials(t, true)
	out := filepath.Join(t.TempDir(), "policy.json")
	stdout, err := templateCmd(t, "--goal", "tests", "--goal", "review", "-o", out)
	require.NoError(t, err)
	require.Contains(t, stdout, "slot(s) to fill")

	doc := readDraft(t, out)
	push := asMap(draftSteps(doc)["push-metadata"])
	require.Equal(t, []string{typeGit}, stepAttestationTypes(push))

	ext := asMap(asMap(doc["externalAttestations"])["code-review"])
	require.Equal(t, "https://aflock.ai/attestations/code-review/v0.5", ext["predicateType"])
	require.Equal(t, "https://aflock.ai/attestations/code-review/v0.5/commithash:", ext["commitSubject"])
	for _, k := range []string{"required", "signerInput", "mergeBase", "diffIdentity"} {
		require.Equal(t, true, ext[k], k)
	}
	require.Equal(t, []any{"push-metadata"}, ext["signersFrom"])

	// The reviewer is the author's to name: one functionary, its identity an unfilled slot, never the tenant's agents.
	funcs := asList(ext["functionaries"])
	require.Len(t, funcs, 1)
	uris := asList(asMap(asMap(funcs[0])["certConstraint"])["uris"])
	require.Len(t, uris, 1)
	require.True(t, strings.HasPrefix(uris[0].(string), "__FILL__ reviewer-identity:"), uris[0])
	require.NotContains(t, uris[0], "/agent/*")

	slots := strings.Join(findFillSlots(doc), "\n")
	require.Contains(t, slots, "reviewer-identity", "the reviewer slot is listed with the slots to fill")
	require.Contains(t, strings.Join(validateErrors(t, out), "\n"), "unfilled template slot", "an unnamed reviewer must not validate")
}

func TestTemplateReviewGoalWithTheReviewerNamedValidates(t *testing.T) {
	sandboxCredentials(t, true)
	out := filepath.Join(t.TempDir(), "policy.json")
	_, err := templateCmd(t, "--goal", "review", "-o", out)
	require.NoError(t, err)
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	slot := findFillSlots(readDraft(t, out))
	require.Len(t, slot, 1)
	text := slot[0][strings.Index(slot[0], "__FILL__"):]
	filled := strings.Replace(string(raw), reviewJSONString(t, text), `"spiffe://`+testTrustDomain+`/tenant/`+testTenant+`/agent/reviewer-1"`, 1)
	require.NoError(t, os.WriteFile(out, []byte(filled), 0o600))
	requireOnlyPlatformPlaceholders(t, out)
}

func TestTemplateReviewGoalRefusesStepControlsItCannotApply(t *testing.T) {
	sandboxCredentials(t, true)
	for _, extra := range [][]string{{"--traced"}, {"--rule", "command-succeeded"}} {
		out := filepath.Join(t.TempDir(), "policy.json")
		_, err := templateCmd(t, append([]string{"--goal", "tests", "--goal", "review", "-o", out}, extra...)...)
		require.Error(t, err, "%v", extra)
		require.Contains(t, err.Error(), "--goal review takes none of", "%v", extra)
		require.NoFileExists(t, out, "nothing is written: the author never holds a review gate without the controls asked for")
	}
}

func TestTemplateReviewGoalIsListedAndNotAnAddedStep(t *testing.T) {
	require.Contains(t, templateGoalIDs(), "review")
	require.NotContains(t, goalIDs(), "review", "policy guide explains catalog goals only")
	sandboxCredentials(t, true)
	out := filepath.Join(t.TempDir(), "policy.json")
	_, err := templateCmd(t, "--goal", "tests", "-o", out)
	require.NoError(t, err)
	_, err = templateCmd(t, "-p", out, "--add-step", "rev", "--goal", "review")
	require.Error(t, err)
	require.Contains(t, err.Error(), "--goal review")
}

// The rule, through OPA as the engine runs it (RegoV0), on the input the engine
// builds for a signerInput external with signersFrom, mergeBase and diffIdentity.
const (
	rvHead    = "dddddddddddddddddddddddddddddddddddddddd"
	rvC       = "cccccccccccccccccccccccccccccccccccccccc"
	rvMB      = "3333333333333333333333333333333333333333"
	rvMBH     = "5555555555555555555555555555555555555555"
	rvRevr    = "spiffe://t/agent/reviewer"
	rvPusher  = "spiffe://t/agent/lane"
	rvRepo    = "github.com/acme/app"
	rvRepoOwn = "acme/app"
)

var (
	rvSame  = "pdi/1:" + strings.Repeat("a", 64)
	rvMoved = "pdi/1:" + strings.Repeat("b", 64)
)

func reviewDenials(t *testing.T, in map[string]any) []string {
	t.Helper()
	r := rego.New(rego.Query("data.pushgate.review.deny"), rego.Module("review.rego", reviewRuleModule),
		rego.SetRegoVersion(ast.RegoV0), rego.Input(in))
	rs, err := r.Eval(context.Background())
	require.NoError(t, err)
	require.Len(t, rs, 1)
	vals := rs[0].Expressions[0].Value.([]any)
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, v.(string))
	}
	return out
}

func reviewInput(head, base string, edits ...func(map[string]any)) map[string]any {
	in := map[string]any{
		"attestation": map[string]any{"head": head, "base": base, "verdict": "APPROVED", "severity": "clean", "scope": "full", "repository": rvRepoOwn},
		"signers":     []any{map[string]any{"uris": []any{rvRevr}}},
		"stepSigners": map[string]any{"push-metadata": []any{map[string]any{"uris": []any{rvPusher}}}},
		"mergeBase":   map[string]any{"commit": base},
		// What Pushgate's token always gets from judge-api: the pushed repository and commit, no identity.
		"diffIdentity": map[string]any{"algo": "pdi/1", "repository": rvRepo,
			"head": map[string]any{"commit": rvHead, "identity": nil, "mergeBase": nil, "pushers": []any{}, "excluded": nil}, "bound": nil},
	}
	for _, e := range edits {
		e(in)
	}
	return in
}

func carriedTo(identity string, pushers ...any) func(map[string]any) {
	return func(in map[string]any) {
		in["diffIdentity"] = map[string]any{"algo": "pdi/1", "repository": rvRepo,
			"head":  map[string]any{"commit": rvHead, "identity": rvSame, "mergeBase": rvMBH, "pushers": []any{}, "excluded": []any{}},
			"bound": map[string]any{"commit": rvC, "identity": identity, "mergeBase": rvMB, "pushers": append([]any{}, pushers...), "excluded": []any{}}}
	}
}

// generatedAt sets the generated paths (path, mode, blob) an identity left out, on the head or the bound commit.
func generatedAt(side string, triples ...[3]string) func(map[string]any) {
	return func(in map[string]any) {
		list := make([]any, 0, len(triples))
		for _, p := range triples {
			list = append(list, map[string]any{"path": p[0], "mode": p[1], "blob": p[2]})
		}
		in["diffIdentity"].(map[string]any)[side].(map[string]any)["excluded"] = list
	}
}

func TestReviewRule(t *testing.T) {
	att := func(k string, v any) func(map[string]any) {
		return func(in map[string]any) { in["attestation"].(map[string]any)[k] = v }
	}
	for _, tc := range []struct {
		name string
		in   map[string]any
		deny string // "" admits
	}{
		{"an approved full review of the pushed commit over its merge base", reviewInput(rvHead, rvMBH), ""},
		{"changes requested", reviewInput(rvHead, rvMBH, att("verdict", "CHANGES_REQUESTED")), "not APPROVED"},
		{"a critical finding", reviewInput(rvHead, rvMBH, att("severity", "critical")), "not clean, nit or suggestion"},
		{"a severity missing", reviewInput(rvHead, rvMBH, func(in map[string]any) { delete(in["attestation"].(map[string]any), "severity") }), "not clean, nit or suggestion"},
		{"a severity not read", reviewInput(rvHead, rvMBH, att("severity", "major")), "not clean, nit or suggestion"},
		{"a suggestion-level approval", reviewInput(rvHead, rvMBH, att("severity", "suggestion")), ""},
		{"an exact review that left files out", reviewInput(rvHead, rvMBH, att("excluded", []any{map[string]any{"path": "gen/x.go"}})), "left files out"},
		{"a partial review", reviewInput(rvHead, rvMBH, att("scope", "partial")), "not full"},
		{"a review over another base", reviewInput(rvHead, rvMB, func(in map[string]any) { in["mergeBase"] = map[string]any{"commit": rvMBH} }), "not the merge base"},
		{"no merge base from the engine", reviewInput(rvHead, rvMBH, func(in map[string]any) { delete(in, "mergeBase") }), "no merge base"},
		{"the reviewer pushed the commit", reviewInput(rvHead, rvMBH, func(in map[string]any) {
			in["stepSigners"] = map[string]any{"push-metadata": []any{map[string]any{"uris": []any{rvRevr}}}}
		}), "who pushed this commit"},
		{"no verified pusher", reviewInput(rvHead, rvMBH, func(in map[string]any) { delete(in, "stepSigners") }), "no verified pusher"},
		{"a person's approval", reviewInput(rvHead, rvMBH, att("approval", map[string]any{"by": "x"})), "person's approval"},
		{"a clean merge of the target branch carries the review", reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher)), ""},
		{"a changed diff does not", reviewInput(rvC, rvMB, carriedTo(rvMoved, rvPusher)), "diff identity"},
		{"an identity the predicate claims is not read", reviewInput(rvC, rvMB, carriedTo(rvMoved, rvPusher), att("identity", rvSame), att("diffIdentity", rvSame)), "diff identity"},
		{"a review of another repository's copy", reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), att("repository", "fork/app")), "not the pushed repository"},
		{"a reviewer who pushed the reviewed commit", reviewInput(rvC, rvMB, carriedTo(rvSame, rvRevr)), "pushed the reviewed commit"},
		{"no pushers named for the reviewed commit", reviewInput(rvC, rvMB, carriedTo(rvSame)), "no verified pusher of the reviewed commit"},
		{"a pusher list read in part", reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher, " ")), "not all verified identities"},
		// The regression: a full review of C, then after approval a merge of the target branch and a change to
		// a generated file only. The identity still matches (generated paths are left out); the rule refuses.
		{"a generated file first changed after approval is not carried",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), generatedAt("head", [3]string{"gen/out.go", "100644", strings.Repeat("e", 40)})), "changed after the reviewed commit"},
		{"a generated file the reviewed commit changed to another blob is not carried",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), generatedAt("head", [3]string{"gen/out.go", "100644", strings.Repeat("e", 40)}),
				generatedAt("bound", [3]string{"gen/out.go", "100644", strings.Repeat("f", 40)})), "changed after the reviewed commit"},
		{"a generated file unchanged since the reviewed commit carries the review",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), generatedAt("head", [3]string{"gen/out.go", "100644", strings.Repeat("e", 40)}),
				generatedAt("bound", [3]string{"gen/out.go", "100644", strings.Repeat("e", 40)})), ""},
		{"the reviewed blob made executable after approval is not carried",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), generatedAt("head", [3]string{"gen/run.sh", "100755", strings.Repeat("e", 40)}),
				generatedAt("bound", [3]string{"gen/run.sh", "100644", strings.Repeat("e", 40)})), "changed after the reviewed commit"},
		// The reviewed generated script is replaced by the target branch's copy at another mode: the pushed
		// commit's identity no longer lists it, the reviewed commit's does. The sets differ, so nothing is carried.
		{"a reviewed generated path the merge took from the target branch is not carried",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher),
				generatedAt("bound", [3]string{"gen/run.sh", "100644", strings.Repeat("e", 40)})), "changed after the reviewed commit"},
		// An older Pushgate states no excluded list for the reviewed commit: unknown, never "none left out".
		{"no excluded list for the reviewed commit carries nothing",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), func(in map[string]any) {
				in["diffIdentity"].(map[string]any)["bound"].(map[string]any)["excluded"] = nil
			}), "reviewed commit's identity left out"},
		{"an exact review signed for a fork's copy of the commit",
			reviewInput(rvHead, rvMBH, att("repository", "fork/app")), "not the pushed repository"},
		{"an exact review with no repository named by the platform",
			reviewInput(rvHead, rvMBH, func(in map[string]any) { delete(in, "diffIdentity") }), "did not name the pushed repository"},
		{"a fork's approval with no facts at all",
			reviewInput(rvHead, rvMBH, att("repository", "fork/app"), func(in map[string]any) { delete(in, "diffIdentity") }), "did not name the pushed repository"},
		{"no excluded list for the pushed commit carries nothing",
			reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), func(in map[string]any) {
				delete(in["diffIdentity"].(map[string]any)["head"].(map[string]any), "excluded")
			}), "did not say which generated paths"},
		{"a carried review that left files out", reviewInput(rvC, rvMB, carriedTo(rvSame, rvPusher), att("excluded", []any{map[string]any{"path": "x"}})), "left files out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := reviewDenials(t, tc.in)
			if tc.deny == "" {
				require.Empty(t, got)
				return
			}
			require.Contains(t, strings.Join(got, " | "), tc.deny)
		})
	}
}

func reviewJSONString(t *testing.T, s string) string {
	t.Helper()
	b := strings.ReplaceAll(s, `\`, `\\`)
	return `"` + strings.ReplaceAll(b, `"`, `\"`) + `"`
}
