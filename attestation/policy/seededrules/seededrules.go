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

// Package seededrules holds the Rego modules that more than one author of a
// policy writes, so `cilock policy template` and the platform's policy
// discovery emit the same bytes for the same rule. Each module follows the
// disciplines in cilock/cli/policy_rules.go: it reads the predicate through
// PredRead (wrapped or bare), fails closed on a missing or mistyped field, and
// builds every message from total accessors.
package seededrules

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Rule ids, the regopolicies names the modules are written under.
const (
	RuleCommandSucceeded = "command-succeeded"
	RuleCommandPin       = "command-pin"
	RuleTestsPass        = "tests-pass"
	RuleSARIFNoErrors    = "sarif-no-errors"
	RuleSecretscanClean  = "secretscan-no-findings"
)

// PredRead is the shape-agnostic read every module opens with, plus field,
// the total accessor every module reads nested evidence through: a field of
// something that is not an object is the default, never an error or
// undefined, so a message built from it cannot drop the deny it belongs to.
const PredRead = `pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d
`

// CommandSucceeded denies a command-run whose exit code is not 0.
const CommandSucceeded = `package commandrun_succeeded

` + PredRead + `
readable_exit { is_number(field(pred, "exitcode", null)) }

deny[msg] {
	not readable_exit
	msg := "unreadable evidence: command-run has no numeric exitcode"
}

deny[msg] {
	readable_exit
	pred.exitcode != 0
	msg := sprintf("wrapped command exited %v, not 0", [pred.exitcode])
}
`

// TestsPass is the module cilock's seeded rule of the same name writes.
const TestsPass = `package tests_pass

` + PredRead + `
summary := field(field(pred, "predicate", {}), "summary", null)

# A count is a nonnegative integer: a negative failed or errors count is not
# "> 0", so it would read as a pass.
count_value(x) { is_number(x); x >= 0; floor(x) == x }

readable {
	is_object(summary)
	count_value(field(summary, "total", null))
	count_value(field(summary, "passed", null))
	count_value(field(summary, "failed", null))
	count_value(field(summary, "errors", 0))
	count_value(field(summary, "skipped", 0))
}

deny[msg] {
	not readable
	msg := "unreadable evidence: test-results needs predicate.summary with total, passed and failed (and any errors or skipped) as nonnegative integers"
}

deny[msg] {
	readable
	summary.total < 1
	msg := "test-results: the report recorded 0 tests; zero tests passing is not tests passing"
}

# A report whose every test was skipped ran nothing: it is not tests passing
# either.
deny[msg] {
	readable
	summary.total >= 1
	summary.passed < 1
	msg := sprintf("test-results: none of %v tests passed (%v skipped)", [summary.total, field(summary, "skipped", 0)])
}

deny[msg] {
	readable
	summary.failed > 0
	msg := sprintf("test-results: %v of %v tests failed", [summary.failed, summary.total])
}

deny[msg] {
	readable
	field(summary, "errors", 0) > 0
	msg := sprintf("test-results: %v tests errored", [field(summary, "errors", 0)])
}
`

// SARIFNoErrors is the module cilock's seeded rule of the same name writes.
const SARIFNoErrors = `package sarif_no_errors

` + PredRead + `
runs := field(field(pred, "report", {}), "runs", null)

# SARIF 2.1.0 §3.58.6: the only levels there are.
sarif_levels := {"none", "note", "warning", "error"}

rules_of(run) = rs { rs := field(field(field(run, "tool", {}), "driver", {}), "rules", null); rs != null } else = []

unreadable_run { r := runs[_]; not is_array(field(r, "results", null)) }

unreadable_run { r := runs[_]; not is_array(rules_of(r)) }

# Configuration overrides and policies can raise a rule's level for this run
# (SARIF 2.1.0 §3.27.10, §3.20.5, §3.14.27). This rule does not resolve them,
# so a run that carries any is unreadable rather than read at the rule's
# default.
unreadable_run {
	r := runs[_]
	inv := field(r, "invocations", [])
	not is_array(inv)
}

unreadable_run {
	r := runs[_]
	inv := field(r, "invocations", [])[_]
	o := field(inv, "ruleConfigurationOverrides", [])
	o != []
}

# SARIF 2.1.0 §3.20.14: an invocation says whether the tool finished. A run
# whose invocation did not, or does not say, has no complete result list, so
# its empty results are not "no errors".
unreadable_run { r := runs[_]; inv := field(r, "invocations", [])[_]; not is_object(inv) }

unreadable_run { r := runs[_]; inv := field(r, "invocations", [])[_]; field(inv, "executionSuccessful", null) != true }

unreadable_run {
	r := runs[_]
	p := field(r, "policies", [])
	p != []
}

results[[run, r]] { run := runs[_]; r := field(run, "results", [])[_] }

# Every way a result names its rule (SARIF 2.1.0 §3.27.5-§3.27.7, §3.52): by
# position through ruleIndex or rule.index, by id through ruleId or rule.id.
# All of them are read, so a result cannot hide its rule behind the one
# spelling a check does not look at.
ref(r) = field(r, "rule", null)

index_refs(r) = {i | i := field(r, "ruleIndex", null); i != null} | {i | i := field(ref(r), "index", null); i != null}

id_refs(r) = {x | x := field(r, "ruleId", null); x != null} | {x | x := field(ref(r), "id", null); x != null}

# A result that is not an object, a level outside SARIF's enum (explicit or a
# rule's default), or a rule reference that cannot be resolved against the
# driver's rules cannot be read as any level, so it is unreadable evidence,
# never a warning.
unreadable_result { results[[_, r]]; not is_object(r) }

unreadable_result { results[[_, r]]; is_object(r); not sarif_levels[field(r, "level", "warning")] }

listed_rule(run, i) {
	is_number(i)
	i >= 0
	i < count(rules_of(run))
	is_object(rules_of(run)[i])
}

unreadable_result { results[[_, r]]; ref(r) != null; not is_object(ref(r)) }

# A rule in a tool extension is out of this rule's reach.
unreadable_result { results[[_, r]]; field(ref(r), "toolComponent", null) != null }

unreadable_result { results[[run, r]]; i := index_refs(r)[_]; not listed_rule(run, i) }

unreadable_result { results[[_, r]]; x := id_refs(r)[_]; not is_string(x) }

unreadable_result { results[[run, r]]; l := default_levels(run, r)[_]; not sarif_levels[l] }

readable {
	is_array(runs)
	count(runs) > 0
	not unreadable_run
	not unreadable_result
}

# A rule id names a rule exactly, or as a hierarchical prefix: "E/sub" is a
# sub-rule of rule "E" (§3.27.5).
names(rule, x) { is_string(x); field(rule, "id", null) == x }

names(rule, x) {
	is_string(x)
	id := field(rule, "id", null)
	is_string(id)
	id != ""
	startswith(x, concat("", [id, "/"]))
}

rule_level(rule) = field(field(rule, "defaultConfiguration", {}), "level", "warning")

# Every rule the result names supplies a default level. A set, so two rules
# sharing an id, or references that disagree, can only add levels: any of
# them at error makes the result an error.
default_levels(run, r) = {l | i := index_refs(r)[_]; l := rule_level(rules_of(run)[i])} | {l |
	x := id_refs(r)[_]
	rule := rules_of(run)[_]
	names(rule, x)
	l := rule_level(rule)
}

# A result's own level wins; with none, its rule's default decides, and with
# neither it is a warning (SARIF 2.1.0 §3.27.10).
error_level(run, r) { field(r, "level", null) == "error" }

error_level(run, r) { field(r, "level", null) == null; default_levels(run, r)["error"] }

where(r) = uri { uri := r.locations[0].physicalLocation.artifactLocation.uri } else = "an unknown location"

tool(run) = field(field(field(run, "tool", {}), "driver", {}), "name", "a tool")

deny[msg] {
	not readable
	msg := "unreadable evidence: sarif needs report.runs as a non-empty array of runs with no configuration overrides or policies, each with a results array of objects whose level is none, note, warning or error and whose rule references name listed driver rules"
}

deny[msg] {
	readable
	results[[run, r]]
	error_level(run, r)
	msg := sprintf("sarif: %v reported an error-level result: rule %v at %v", [tool(run), field(r, "ruleId", "unnamed"), where(r)])
}
`

// SecretscanClean is the module cilock's seeded rule of the same name writes.
const SecretscanClean = `package secretscan_no_findings

` + PredRead + `
# Absent is unreadable; the attestor always writes the key (secretscan
# config.go), and only an explicit null reads as no findings.
findings = [] { pred.findings == null }

findings = fs {
	is_array(field(pred, "findings", null))
	fs := pred.findings
}

mismatches = [] { field(pred, "scope", null) == null }

mismatches = [] {
	is_object(field(pred, "scope", null))
	field(pred.scope, "productDigestMismatches", null) == null
}

mismatches = ms {
	is_array(field(field(pred, "scope", {}), "productDigestMismatches", null))
	ms := pred.scope.productDigestMismatches
}

# A finding that is not an object is still a finding, but one that cannot be
# read: unreadable, so it can neither pass nor lose its deny to its message.
unreadable_finding { f := findings[_]; not is_object(f) }

readable {
	is_array(findings)
	is_array(mismatches)
	not unreadable_finding
}

deny[msg] {
	not readable
	msg := "unreadable evidence: secretscan needs a findings list of objects and a readable scope"
}

deny[msg] {
	readable
	f := findings[_]
	msg := sprintf("secretscan: %v finding(s), e.g. rule %v at %v", [count(findings),
		field(f, "ruleId", "unnamed"), field(f, "location", "an unknown location")])
}

deny[msg] {
	readable
	count(mismatches) > 0
	msg := sprintf("secretscan: %v product(s) changed between recording and scanning", [count(mismatches)])
}
`

// argvSlot is where CommandPin writes the argv.
const argvSlot = "__ARGV__"

// CommandPinModule denies a command-run whose argv is not the pinned one. Use
// CommandPin to fill the slot.
const CommandPinModule = `package commandrun_pinned

` + PredRead + `
expected := ` + argvSlot + `

readable_cmd { is_array(field(pred, "cmd", null)) }

deny[msg] {
	not readable_cmd
	msg := "unreadable evidence: command-run has no cmd argv"
}

deny[msg] {
	readable_cmd
	pred.cmd != expected
	msg := sprintf("command must be %v; got %v", [expected, pred.cmd])
}
`

// CommandPin is CommandPinModule with argv as the pinned command. A command
// needs an executable, so an empty argv or a blank first word is refused; every
// later word is data, including an empty one (`printf '%s' ”`), and is pinned
// exactly because the module compares the whole list.
func CommandPin(argv []string) (string, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return "", errors.New("the argv names no executable")
	}
	lit, err := json.Marshal(argv)
	if err != nil {
		return "", fmt.Errorf("argv: %w", err)
	}
	return strings.Replace(CommandPinModule, argvSlot, string(lit), 1), nil
}
