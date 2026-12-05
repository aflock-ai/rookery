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

package policyinput

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

const requestID = "5b1f0c2a-0000-5000-8000-000000000000"

func subject(name, digest string) map[string]any {
	return map[string]any{"name": name, "digest": map[string]any{"sha256": digest}}
}

func statement(predicateType string, predicate map[string]any, subjects ...map[string]any) map[string]any {
	s := make([]any, 0, len(subjects))
	for _, x := range subjects {
		s = append(s, x)
	}
	return map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       s,
		"predicateType": predicateType,
		"predicate":     predicate,
	}
}

func exceptionStatement() map[string]any {
	p := policyException()
	d, err := ChangeDigest(p["repo"].(string), p["head"].(string), p["tree"].(string), p["base"].(string))
	if err != nil {
		panic(err)
	}
	return statement(PolicyExceptionType, p, subject("change:grp_judge_9ea4a7d6e", d), subject("request:"+requestID, hex64))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestChangeDigestIsSHA256OfCanonicalJSON(t *testing.T) {
	got, err := ChangeDigest("github.com/acme/api", hex40, strings.Repeat("c", 40), strings.Repeat("d", 40))
	if err != nil {
		t.Fatal(err)
	}
	canonical := `{"base":"` + strings.Repeat("d", 40) + `","head":"` + hex40 + `","repo":"github.com/acme/api","tree":"` + strings.Repeat("c", 40) + `"}`
	sum := sha256.Sum256([]byte(canonical))
	if want := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("change digest %s, want %s", got, want)
	}
	for _, repo := range []string{"", "github.com/acme/a b", "github.com/acme/é", "github.com/\"x\"", "github.com/a\\b"} {
		if _, err := ChangeDigest(repo, hex40, hex40, hex40); err == nil {
			t.Fatalf("repo %q: accepted", repo)
		}
	}
}

func TestParseStatementAcceptsEachShape(t *testing.T) {
	commit := "commit:" + hex40
	for name, st := range map[string]map[string]any{
		"declared-work":    statement(DeclaredWorkType, declaredWork(), subject(commit, hex64)),
		"policy-addition":  statement(PolicyAdditionType, policyAddition(), subject(commit, hex64)),
		"policy-exception": exceptionStatement(),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := ParseStatement(mustJSON(t, st))
			if err != nil {
				t.Fatal(err)
			}
			switch s.PredicateType {
			case DeclaredWorkType:
				if s.DeclaredWork == nil || s.Commit != hex40 || s.CommitDigest != hex64 {
					t.Fatalf("%+v", s)
				}
			case PolicyAdditionType:
				if s.PolicyAddition == nil || s.PolicyAddition.Class != "design-signed" || s.Commit != hex40 {
					t.Fatalf("%+v", s)
				}
			case PolicyExceptionType:
				if s.PolicyException == nil || s.ChangeID != "grp_judge_9ea4a7d6e" || s.RequestID != requestID || s.Commit != "" {
					t.Fatalf("%+v", s)
				}
			}
		})
	}
}

func TestParseStatementRefuses(t *testing.T) {
	commit := "commit:" + hex40
	add := func() map[string]any { return statement(PolicyAdditionType, policyAddition(), subject(commit, hex64)) }
	subjects := func(st map[string]any) []any { return st["subject"].([]any) }
	cases := map[string]map[string]any{}
	put := func(name string, base func() map[string]any, mutate func(map[string]any)) {
		st := base()
		mutate(st)
		cases[name] = st
	}
	put("legacy statement type", add, func(s map[string]any) { s["_type"] = "https://in-toto.io/Statement/v0.1" })
	put("other predicate type", add, func(s map[string]any) { s["predicateType"] = "https://slsa.dev/provenance/v1" })
	put("next version", add, func(s map[string]any) { s["predicateType"] = strings.Replace(PolicyAdditionType, "v0.1", "v0.2", 1) })
	put("invalid predicate", add, func(s map[string]any) { s["predicate"].(map[string]any)["class"] = "" })
	put("unknown statement member", add, func(s map[string]any) { s["requirement"] = "x" })
	put("no subject", add, func(s map[string]any) { s["subject"] = []any{} })
	put("two commits", add, func(s map[string]any) {
		s["subject"] = append(subjects(s), subject("commit:"+strings.Repeat("e", 40), hex64))
	})
	put("short commit", add, func(s map[string]any) { s["subject"] = []any{subject("commit:abc123", hex64)} })
	put("sha256 commit id", add, func(s map[string]any) { s["subject"] = []any{subject("commit:"+hex64, hex64)} })
	put("uppercase commit", add, func(s map[string]any) { s["subject"] = []any{subject("commit:"+strings.ToUpper(hex40), hex64)} })
	put("commit without sha256", add, func(s map[string]any) {
		s["subject"] = []any{map[string]any{"name": commit, "digest": map[string]any{"sha1": hex40}}}
	})
	put("change subject on an addition", add, func(s map[string]any) { s["subject"] = []any{subject("change:x", hex64)} })
	put("dw with a request subject", func() map[string]any {
		return statement(DeclaredWorkType, declaredWork(), subject(commit, hex64))
	}, func(s map[string]any) { s["subject"] = append(subjects(s), subject("request:"+requestID, hex64)) })

	put("exception without request", exceptionStatement, func(s map[string]any) { s["subject"] = subjects(s)[:1] })
	put("exception without change", exceptionStatement, func(s map[string]any) { s["subject"] = subjects(s)[1:] })
	put("exception with a commit too", exceptionStatement, func(s map[string]any) { s["subject"] = append(subjects(s), subject(commit, hex64)) })
	put("exception two changes", exceptionStatement, func(s map[string]any) { s["subject"] = append(subjects(s), subjects(s)[0]) })
	put("change digest of another head", exceptionStatement, func(s map[string]any) {
		s["predicate"].(map[string]any)["head"] = strings.Repeat("e", 40)
	})
	put("change digest of another repo", exceptionStatement, func(s map[string]any) {
		s["predicate"].(map[string]any)["repo"] = "github.com/testifysec/other"
	})
	put("empty change id", exceptionStatement, func(s map[string]any) {
		subjects(s)[0].(map[string]any)["name"] = "change:"
	})
	put("change id with a space", exceptionStatement, func(s map[string]any) {
		subjects(s)[0].(map[string]any)["name"] = "change:a b"
	})
	put("request not uuidv5", exceptionStatement, func(s map[string]any) {
		subjects(s)[1] = subject("request:5b1f0c2a-0000-4000-8000-000000000000", hex64)
	})
	put("request uppercase", exceptionStatement, func(s map[string]any) {
		subjects(s)[1] = subject("request:"+strings.ToUpper(requestID), hex64)
	})
	put("request digest short", exceptionStatement, func(s map[string]any) {
		subjects(s)[1] = subject("request:"+requestID, "aa01")
	})
	put("repo with a space", exceptionStatement, func(s map[string]any) {
		s["predicate"].(map[string]any)["repo"] = "github.com/a b"
	})

	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseStatement(mustJSON(t, st)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := ParseStatement(append(mustJSON(t, add()), []byte(" {}")...)); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestIsPolicyInputStatement(t *testing.T) {
	raw := mustJSON(t, exceptionStatement())
	if !IsPolicyInputStatement(raw) {
		t.Fatal("an exception statement is not recognized")
	}
	for _, other := range [][]byte{
		[]byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1"}`),
		[]byte(`{"steps":{}}`),
		[]byte(`not json`),
	} {
		if IsPolicyInputStatement(other) {
			t.Fatalf("%s recognized", other)
		}
	}
	// A type this package does not define, in its namespace, is still a
	// policy input: a signer must refuse it rather than sign it unchecked.
	next := []byte(`{"predicateType":"https://testifysec.com/attestations/policy-exception/v0.2"}`)
	if !IsPolicyInputStatement(next) {
		t.Fatal("a later policy-exception version is not recognized")
	}
}
