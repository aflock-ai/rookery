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

package cigate

import (
	"encoding/json"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/policy"
)

const gitModule = "package g_git\n\ndeny[msg] {\n\tx := input\n\tx.commithashverified == false\n\tmsg := \"not verified clean\"\n}\n"

// pinModule is a command-run module in the shape the platform emits for a pinned step.
func pinModule(list string) string {
	return "package pinned\n\nexpected := " + list + `

readable_cmd {
	is_array(input.cmd)
}

deny[msg] {
	not readable_cmd
	msg := "command-run cmd is not a list"
}

deny[msg] {
	readable_cmd
	input.cmd != expected
	msg := "wrong command"
}
`
}

func regoList(argv []string) string {
	b, _ := json.Marshal(argv)
	return string(b)
}

func pinStep(modules ...string) policy.Step {
	rego := make([]policy.RegoPolicy, 0, len(modules))
	for i, m := range modules {
		rego = append(rego, policy.RegoPolicy{Name: fmt.Sprintf("cmd-%d.rego", i), Module: []byte(m)})
	}
	return policy.Step{Name: "tests", Attestations: []policy.Attestation{
		{Type: "https://aflock.ai/attestations/git/v0.1", RegoPolicies: []policy.RegoPolicy{{Name: "git.rego", Module: []byte(gitModule)}}},
		{Type: "https://aflock.ai/attestations/environment/v0.1"},
		{Type: "https://aflock.ai/attestations/command-run/v0.2", RegoPolicies: rego},
	}}
}
