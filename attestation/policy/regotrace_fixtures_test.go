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

// Fixtures copied verbatim from fix/rego-strict-helpers
// (regostricthelpers_test.go, PR #19536), the TRAINING set the trace
// observer is replayed against.

const vulnsOneMissingSev = `{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`

// Each module means "deny any vuln whose sev is not low" (or reads a field
// the predicate lacks one step away from the deny body).
var reachedReads = []struct {
	name, predicate, path string
	modules               []string
}{
	{"comprehension", vulnsOneMissingSev, "sev", []string{`package p
deny[msg] { count([v | v := input.vulns[_]; v.sev != "low"]) > 0; msg := "non-low" }`}},
	{"helper rule", vulnsOneMissingSev, "sev", []string{`package p
deny[msg] { nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`}},
	{"set helper iterated", vulnsOneMissingSev, "sev", []string{`package p
deny[msg] { bad[_]; msg := "non-low" }
bad[v] { v := input.vulns[_]; v.sev != "low" }`}},
	{"set helper counted", vulnsOneMissingSev, "sev", []string{`package p
deny[msg] { count(nonlow) > 0; msg := "non-low" }
nonlow[v.id] { v := input.vulns[_]; v.sev != "low" }`}},
	{"function", vulnsOneMissingSev, "x.sev", []string{`package p
deny[msg] { v := input.vulns[_]; nonlow(v); msg := "non-low" }
nonlow(x) { x.sev != "low" }`}},
	{"function given input", `{}`, "x.a", []string{`package p
deny[msg] { chk(input); msg := "m" }
chk(x) { x.a != "ok" }`}},
	{"function result", vulnsOneMissingSev, "x.sev", []string{`package p
deny[msg] { v := input.vulns[_]; s := sev(v); s != "low"; msg := "non-low" }
sev(x) := x.sev`}},
	{"helper value", `{}`, "input.severity", []string{`package p
deny[msg] { severity == "high"; msg := "high" }
severity := input.severity`}},
	{"comprehension over a missing collection", `{}`, "input.items", []string{`package p
deny[msg] { count([x | x := input.items[_]]) > 3; msg := "too many" }`}},
	{"comprehension head", `{"items":[{"name":"a"},{}]}`, "name", []string{`package p
deny[msg] { names := {x.name | x := input.items[_]}; names["evil"]; msg := "evil" }`}},
	{"transitive", vulnsOneMissingSev, "x.sev", []string{`package p
deny[msg] { nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; bad(v) }
bad(x) { x.sev != "low" }`}},
	{"function in another module", vulnsOneMissingSev, "x.sev", []string{`package p
import data.helpers
deny[msg] { v := input.vulns[_]; helpers.nonlow(v); msg := "non-low" }`, `package helpers
nonlow(x) { x.sev != "low" }
deny[msg] { false; msg := "never" }`}},
	{"rule by data path", vulnsOneMissingSev, "sev", []string{`package p
deny[msg] { data.helpers.nonlow; msg := "non-low" }`, `package helpers
nonlow { v := input.vulns[_]; v.sev != "low" }
deny[msg] { false; msg := "never" }`}},
}

// deploy/dist/rego/commandrun-keyguard.rego, verbatim apart from comments:
// _kg has one body per input shape (standalone predicate, cross-step wrap),
// so one is always undefined by design. The VSA replay of past
// verifications refused 702 of 704 with the first cut of this flag, which
// probed each body on its own.
const keyguardDenies = `package commandrun.keyguard

deny[msg] {
	_kg
	not _kg.applied == true
	msg := "command-run keyGuard.applied is not true"
}

deny[msg] {
	_kg
	not _kg.dumpable == false
	msg := "command-run keyGuard.dumpable is not false"
}

_kg := input._meta.keyGuard

_kg := input.attestation._meta.keyGuard
`

const keyguardModule = keyguardDenies + `
deny[msg] {
	not _kg
	msg := "command-run keyGuard evidence missing"
}
`
