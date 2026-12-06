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

// formal:differential
//
// Binds the policy additions and exceptions model
// (formal/policy-exceptions, PolicyExceptions/Model.lean) to the decision
// functions in policy_inputs.go. The model writes every case and its verdict
// (PolicyExceptions/Vectors.lean renders vectors/policy-exceptions.json, and a
// staleness gate holds the file to the model); this test rebuilds each case as
// a Go policy, change and set of verified inputs and requires the same
// verdict. A signer is a person exactly when its functionary pins aal2, as the
// verifier reads it from the leaf.

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const policyExceptionsVectors = "../../formal/policy-exceptions/vectors/policy-exceptions.json"

type peSigner struct {
	ID     int  `json:"id"`
	Person bool `json:"person"`
}

type peWaiver struct {
	Functionaries []peSigner `json:"functionaries"`
	MaxTTL        int        `json:"maxTtl"`
	Separate      bool       `json:"separate"`
}

type peStep struct {
	Name          int        `json:"name"`
	Functionaries []peSigner `json:"functionaries"`
	Cls           *int       `json:"cls"`
	Waiver        *peWaiver  `json:"waiver"`
}

type peSigned struct {
	Step     int      `json:"step"`
	Cls      int      `json:"cls"`
	Commit   int      `json:"commit"`
	Signer   peSigner `json:"signer"`
	Key      [3]int   `json:"key"`
	SignedAt int64    `json:"signedAt"`
	Expires  int64    `json:"expires"`
}

type peCase struct {
	Now int64 `json:"now"`
	Obs struct {
		Complete bool  `json:"complete"`
		Paths    []int `json:"paths"`
	} `json:"obs"`
	Evidence   []peSigned `json:"evidence"`
	Additions  []peSigned `json:"additions"`
	Exceptions []peSigned `json:"exceptions"`
	Want       struct {
		Verdict string `json:"verdict"`
		Steps   []int  `json:"steps"`
	} `json:"want"`
}

type peTable struct {
	Policy struct {
		Steps      []peStep                     `json:"steps"`
		Requesters map[string][]json.RawMessage `json:"requesters"`
	} `json:"policy"`
	Map    [][2]int `json:"map"`
	Change struct {
		Key     [3]int `json:"key"`
		Lineage []int  `json:"lineage"`
		Pusher  int    `json:"pusher"`
		Owner   int    `json:"owner"`
	} `json:"change"`
	Cases []peCase `json:"cases"`
}

func peID(n int) string { return fmt.Sprint(n) }

func peFunctionary(s peSigner) Functionary {
	cc := CertConstraint{Emails: []string{peID(s.ID)}}
	if s.Person {
		cc.MinAssuranceLevel = "aal2"
	}
	return Functionary{Type: "root", CertConstraint: cc}
}

func peFunctionaries(ss []peSigner) []Functionary {
	out := make([]Functionary, 0, len(ss))
	for _, s := range ss {
		out = append(out, peFunctionary(s))
	}
	return out
}

// peMatch is the model's signer equality: same id, same kind.
func peMatch(f Functionary, s InputSigner) bool {
	return f.CertConstraint.Emails[0] == s.ID && (f.CertConstraint.MinAssuranceLevel != "") == s.Person
}

func peInputSigner(s peSigner) InputSigner { return InputSigner{ID: peID(s.ID), Person: s.Person} }

func (tbl peTable) policy(t *testing.T) Policy {
	p := Policy{Steps: map[string]Step{}, Additions: map[string]AdditionClass{}}
	for _, st := range tbl.Policy.Steps {
		s := Step{Name: peID(st.Name), Functionaries: peFunctionaries(st.Functionaries)}
		if st.Cls != nil {
			s.AppliesTo = &StepAppliesTo{Class: peID(*st.Cls)}
		}
		if st.Waiver != nil {
			s.Waiver = &StepWaiver{Functionaries: peFunctionaries(st.Waiver.Functionaries),
				MaxTTL: fmt.Sprintf("%ds", st.Waiver.MaxTTL), Separate: st.Waiver.Separate}
		}
		p.Steps[s.Name] = s
	}
	for cls, reqs := range tbl.Policy.Requesters {
		var menu AdditionClass
		for _, raw := range reqs {
			var self string
			if json.Unmarshal(raw, &self) == nil {
				require.Equal(t, RequesterSelf, self)
				menu.Requesters = append(menu.Requesters, RequesterSelf)
				continue
			}
			var s peSigner
			require.NoError(t, json.Unmarshal(raw, &s))
			menu.Functionaries = append(menu.Functionaries, peFunctionary(s))
		}
		if len(menu.Requesters)+len(menu.Functionaries) > 0 {
			p.Additions[cls] = menu
		}
	}
	return p
}

// peDecide runs the Go decision functions on one case. Class selection and
// step satisfaction are the engine's existing appliesTo scoping and step
// verification; they are restated here in the model's terms.
func (tbl peTable) peDecide(p Policy, c peCase) Decision {
	key := tbl.Change.Key
	cc := ChangeContext{Head: peID(key[0]), Tree: peID(key[1]), Base: peID(key[2]),
		Pusher: peID(tbl.Change.Pusher), PusherOwner: peID(tbl.Change.Owner), Now: time.Unix(c.Now, 0)}
	for _, l := range tbl.Change.Lineage {
		cc.Lineage = append(cc.Lineage, peID(l))
	}
	adds := make([]VerifiedAddition, 0, len(c.Additions))
	for _, a := range c.Additions {
		adds = append(adds, VerifiedAddition{Class: peID(a.Cls), Commit: peID(a.Commit), Signer: peInputSigner(a.Signer)})
	}
	excs := make([]VerifiedException, 0, len(c.Exceptions))
	for _, e := range c.Exceptions {
		excs = append(excs, VerifiedException{Step: peID(e.Step), Head: peID(e.Key[0]), Tree: peID(e.Key[1]),
			Base: peID(e.Key[2]), Signer: peInputSigner(e.Signer), SignedAt: time.Unix(e.SignedAt, 0),
			Expires: time.Unix(e.Expires, 0)})
	}
	scope := requestedClasses(p, cc, adds, peMatch)
	for _, m := range tbl.Map {
		if !c.Obs.Complete || slices.Contains(c.Obs.Paths, m[0]) {
			scope = append(scope, peID(m[1]))
		}
	}
	var failing []string
	for _, name := range p.sortedStepNames() {
		st := p.Steps[name]
		if st.AppliesTo != nil && !slices.Contains(scope, st.AppliesTo.Class) {
			continue
		}
		satisfied := slices.ContainsFunc(c.Evidence, func(e peSigned) bool {
			return peID(e.Step) == name && anyMatch(st.Functionaries, peInputSigner(e.Signer), peMatch) && e.Key == key
		})
		if _, waived := waivingException(p, name, cc, excs, peMatch); !satisfied && !waived {
			failing = append(failing, name)
		}
	}
	return decide(p, failing, !c.Obs.Complete)
}

func TestFormalDifferentialPolicyExceptions(t *testing.T) {
	raw, err := os.ReadFile(policyExceptionsVectors)
	require.NoError(t, err, "the model's table ships with rookery")
	var tbl peTable
	require.NoError(t, json.Unmarshal(raw, &tbl))
	require.NotEmpty(t, tbl.Cases)
	p := tbl.policy(t)

	seen := map[string]int{}
	for i, c := range tbl.Cases {
		want := Decision{Verdict: c.Want.Verdict, Steps: []string{}}
		for _, s := range c.Want.Steps {
			want.Steps = append(want.Steps, peID(s))
		}
		got := tbl.peDecide(p, c)
		if got.Steps == nil {
			got.Steps = []string{}
		}
		require.Equal(t, want, got, "case %d: %+v", i, c)
		seen[want.Verdict]++
	}
	verdicts := make([]string, 0, len(seen))
	for v := range seen {
		verdicts = append(verdicts, v)
	}
	sort.Strings(verdicts)
	require.Equal(t, []string{VerdictAllow, VerdictHeld, VerdictRefusedIncomplete, VerdictRefusedMissing}, verdicts,
		"the table reaches every verdict, so no branch passes vacuously")
	t.Logf("formal:differential: cases=%d verdicts=%v", len(tbl.Cases), seen)
}
