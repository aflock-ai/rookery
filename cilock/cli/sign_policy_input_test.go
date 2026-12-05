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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policyinput"
)

func policyAdditionStatement(class string) []byte {
	return []byte(`{"_type":"https://in-toto.io/Statement/v1",` +
		`"subject":[{"name":"commit:` + strings.Repeat("a", 40) + `","digest":{"sha256":"` + strings.Repeat("b", 64) + `"}}],` +
		`"predicateType":"` + policyinput.PolicyAdditionType + `",` +
		`"predicate":{"class":"` + class + `","reason":"design is ready","content":"full"}}`)
}

func TestRefuseInvalidPolicyInput(t *testing.T) {
	if err := refuseInvalidPolicyInput(intoto.PayloadType, policyAdditionStatement("design-signed")); err != nil {
		t.Fatalf("a valid policy-addition statement: %v", err)
	}
	refused := map[string]struct {
		payloadType string
		data        []byte
		want        string
	}{
		"empty class":        {intoto.PayloadType, policyAdditionStatement(""), "a verifier would refuse"},
		"signed as a policy": {"https://witness.testifysec.com/policy/v0.1", policyAdditionStatement("design-signed"), "--datatype " + intoto.PayloadType},
		"unknown version": {intoto.PayloadType, []byte(strings.Replace(string(policyAdditionStatement("x")),
			"policy-addition/v0.1", "policy-addition/v0.2", 1)), "not one this verifier knows"},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			err := refuseInvalidPolicyInput(c.payloadType, c.data)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want it to say %q", err, c.want)
			}
		})
	}
	for name, data := range map[string][]byte{
		"a policy":        []byte(`{"steps":{},"expires":"2030-01-01T00:00:00Z"}`),
		"slsa provenance": []byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject":[],"predicate":{}}`),
		"not json":        []byte("plain bytes"),
	} {
		if err := refuseInvalidPolicyInput(intoto.PayloadType, data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// The sign command runs the check before it loads a signer: an invalid
// statement is refused with no key given.
func TestSignRefusesAnInvalidPolicyAdditionBeforeLoadingASigner(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "addition.json")
	if err := os.WriteFile(in, policyAdditionStatement(""), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, _ := newSignCmd()
	cmd.SetArgs([]string{"-f", in, "-t", intoto.PayloadType, "-o", filepath.Join(dir, "out.json")})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "a verifier would refuse") {
		t.Fatalf("err %v", err)
	}
}
