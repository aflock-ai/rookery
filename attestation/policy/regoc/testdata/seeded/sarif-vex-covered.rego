package vex_covered

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

vex_step := "vex"
products := {p | p := ["pkg:oci/app@sha256:\u003cdigest\u003e"][_]}

runs := field(field(pred, "report", {}), "runs", null)

unreadable_run { r := runs[_]; not is_array(field(r, "results", null)) }

# SARIF 2.1.0 §3.20.14: a run whose invocation did not finish, or does not
# say, has no complete result list, so its empty results need no VEX only
# in appearance.
unreadable_run { r := runs[_]; not is_array(field(r, "invocations", [])) }

unreadable_run { r := runs[_]; inv := field(r, "invocations", [])[_]; not is_object(inv) }

unreadable_run { r := runs[_]; inv := field(r, "invocations", [])[_]; field(inv, "executionSuccessful", null) != true }

valid_id(id) { is_string(id); id != "" }

unnamed_result { r := runs[_].results[_]; not valid_id(field(r, "ruleId", null)) }

scan_readable {
	is_array(runs)
	count(runs) > 0
	not unreadable_run
	not unnamed_result
}

finding_ids[id] = names {
	r := runs[_].results[_]
	id := r.ruleId
	names := {id}
}

vex_docs[d] {
	c := input.steps[vex_step].collections[_]
	d := field(field(c, "attestations", {}), "https://openvex.dev/ns", {})["vexDocument"]
}

vex_readable {
	count(vex_docs) > 0
	not unreadable_vex
}

unreadable_vex { d := vex_docs[_]; not is_array(field(d, "statements", null)) }

statement_names(s) = names {
	v := field(s, "vulnerability", {})
	names := {n | n := field(v, "name", ""); n != ""} | {n | n := field(v, "@id", ""); n != ""} | {a | a := field(v, "aliases", [])[_]; a != ""}
}

statement_products(s) = ids {
	ids := {i | p := field(s, "products", [])[_]; i := field(p, "@id", "")} |
		{i | p := field(s, "products", [])[_]; i := field(field(p, "identifiers", {}), "purl", "")} |
		{i | p := field(s, "products", [])[_]; i := field(field(p, "hashes", {}), "sha-256", "")}
}

# An empty products list accepts a statement for any product.
product_matches(s) { count(products) == 0 }

product_matches(s) { count(products & statement_products(s)) > 0 }

settled(s) { field(s, "status", "") == "fixed" }

settled(s) {
	field(s, "status", "") == "not_affected"
	j := field(s, "justification", "")
	is_string(j)
	j != ""
}

covered(id) {
	d := vex_docs[_]
	s := d.statements[_]
	count(finding_ids[id] & statement_names(s)) > 0
	product_matches(s)
	settled(s)
}

deny[msg] {
	not scan_readable
	msg := "unreadable evidence: the scan report this rule reads is missing or malformed"
}

# No findings needs no VEX; a finding with no readable VEX fails closed.
deny[msg] {
	scan_readable
	count(finding_ids) > 0
	not vex_readable
	msg := sprintf("unreadable evidence: no readable OpenVEX document from step %v (add it to attestationsFrom and record it with -a vex)", [vex_step])
}

deny[msg] {
	scan_readable
	vex_readable
	finding_ids[id]
	not covered(id)
	msg := sprintf("vex: %v is not covered by a VEX statement for %v with status fixed, or not_affected with a justification", [id, concat(", ", sort([p | products[p]]))])
}
