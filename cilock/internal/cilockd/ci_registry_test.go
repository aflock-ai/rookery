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

package cilockd

import (
	"slices"
	"testing"
)

// cilockd forwards an attestor, and an option to it, only if cilock's registry
// has them (cilockd-agent-led-gates.md section 4). The lookup is per attestor:
// `--attestor-git-changes-target-ref` is git-changes' target-ref, and the same
// flag reached as git's changes-target-ref is an option git does not have.
func fakeAttestors(attestor, option string) bool {
	opts, ok := map[string][]string{
		"command-run": {"keep-arg"},
		"git":         {"allow-subdirectory"},
		"git-changes": {"target-ref", "embed-head-trees"},
	}[attestor]
	return ok && (option == "" || slices.Contains(opts, option))
}

func attReq(name string, opts map[string]any) map[string]any {
	a := map[string]any{"name": name}
	if opts != nil {
		a["options"] = opts
	}
	return map[string]any{"argv": []string{"true"}, "attestors": []any{a}}
}

func TestCIRunForwardsOnlyWhatTheRegistryHas(t *testing.T) {
	for name, tc := range map[string]struct {
		req   map[string]any
		start bool
	}{
		"registered, no option":        {attReq("git", nil), true},
		"registered option":            {attReq("git-changes", map[string]any{"target-ref": "main"}), true},
		"unknown attestor":             {attReq("no-such", nil), false},
		"option of another attestor":   {attReq("git", map[string]any{"target-ref": "main"}), false},
		"flag split at the wrong dash": {attReq("git", map[string]any{"changes-target-ref": "main"}), false},
		"unknown option":               {attReq("git-changes", map[string]any{"base": "main"}), false},
		"no attestor at all":           {map[string]any{"argv": []string{"true"}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := &recRunner{}
			ci := NewCITools(newFakeWorkspace(), r)
			ci.Attestors = fakeAttestors
			res := callCI(t, serveCI(t, ci, callerA), toolCIRun, tc.req)
			if !tc.start {
				if got := codeOf(t, res); got != CodeCIRequestSchema {
					t.Fatalf("code %q, want %q", got, CodeCIRequestSchema)
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.start]; r.count() != want {
				t.Fatalf("started %d runs, want %d: %v", r.count(), want, res)
			}
		})
	}
}

// With no registry configured a request naming an attestor is refused: an
// unknown registry is not one that has everything.
func TestCIRunWithNoRegistryRefusesEveryAttestor(t *testing.T) {
	r := &recRunner{}
	ci := NewCITools(newFakeWorkspace(), r)
	addr := serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: ci}, &callerA)
	if got := codeOf(t, callCI(t, addr, toolCIRun, attReq("git", nil))); got != CodeCIRequestSchema {
		t.Fatalf("code %q, want %q", got, CodeCIRequestSchema)
	}
	if r.count() != 0 {
		t.Fatalf("started %d runs", r.count())
	}
	callCI(t, addr, toolCIRun, map[string]any{"argv": []string{"true"}})
	if r.count() != 1 {
		t.Fatalf("a request naming no attestor needs no registry: started %d", r.count())
	}
}
