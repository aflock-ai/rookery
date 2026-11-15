package sarif_no_errors

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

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
