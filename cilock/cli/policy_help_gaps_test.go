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

package cli

import (
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// Each fact here was learned by hitting it while authoring a cross-step,
// conditional policy with nothing but cilock's own help (#13459). Every one is
// a contract the engine enforces, so the place an author reads first must
// state it.
func TestPolicyHelpStatesTheContractsAuthorsHit(t *testing.T) {
	flag := func(name string) string {
		f := VerifyCmd().Flags().Lookup(name)
		if f == nil {
			t.Fatalf("verify has no --%s flag", name)
		}
		return f.Usage
	}
	cases := []struct {
		gap, where, text string
		want             []string
	}{
		{"3 functionary source", "policy template --help", PolicyTemplateCmd().Long,
			[]string{"agent enrolled on THIS host", "cilock agent status"}},
		{"7 every step required", "policy template --help", PolicyTemplateCmd().Long,
			[]string{"Every step is required", `"required": false`, `"optional"`, "own\nstep"}},
		{"2 no step removal", "policy template --help", PolicyTemplateCmd().Long,
			[]string{"never\nremoves one"}},
		{"7 every step required", "policy guide --topic chain", guideTopicChain,
			[]string{"A step is required unless", `"required": false`, "ANY collection of its name passes"}},
		{"4 collection entry fields", "policy guide --topic chain", guideTopicChain,
			[]string{"{attestations, name, reference, tsaTime, signers}", "never handed an empty list"}},
		{"11 nested VSA", "policy guide --topic chain", guideTopicChain,
			[]string{"childPolicyDigest", "commitSubject", "admitFailedVerdicts"}},
		{"12 evidence-keyed external", "policy guide --topic chain", guideTopicChain,
			[]string{"subjectFrom", "per collection", "reachable from main"}},
		{"5 engine-owned fields", "policy input --help", PolicyInputCmd().Long,
			[]string{"input.collection.tsaTime", "input.steps.<step>.collections[]", "tsaTime, signers}"}},
		{"8 vsa subject", "verify --vsa-outfile", flag("vsa-outfile"),
			[]string{"sha1:<sha>", "<commitSubject><sha>"}},
		{"9 vsa timestamp", "verify --vsa-timestamp-servers", flag("vsa-timestamp-servers"),
			[]string{"childPolicyDigest", "RFC 3161"}},
		{"10 commit is platform-only", "verify --commit", flag("commit"),
			[]string{"does not read it", "--subjects sha1:<sha>"}},
	}
	for _, c := range cases {
		for _, w := range c.want {
			if !strings.Contains(c.text, w) {
				t.Errorf("gap %s: %s does not say %q", c.gap, c.where, w)
			}
		}
	}
}

// A local verify with --commit and no subject names the commit as the
// subject to pass, instead of a bare "at least one subject is required"
// (#13459 item 10).
func TestVerifyNoSubjectErrorNamesTheCommitAsASubject(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	err := buildNoSubjectError(options.VerifyOptions{CommitHash: sha})
	if err == nil || !strings.Contains(err.Error(), "--subjects sha1:"+sha) {
		t.Fatalf("got %v, want the error to name --subjects sha1:%s", err, sha)
	}
	if err := buildNoSubjectError(options.VerifyOptions{}); strings.Contains(err.Error(), "--commit") {
		t.Errorf("no --commit given, but the error mentions it: %v", err)
	}
}
