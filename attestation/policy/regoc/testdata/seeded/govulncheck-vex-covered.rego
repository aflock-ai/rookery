package vex_covered

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

vex_step := "vex"
products := {p | p := ["pkg:golang/example.com/app"][_]}

summary := field(pred, "summary", {})

scan_findings = [] { summary.findings == null }

scan_findings = fs {
	is_array(field(summary, "findings", null))
	fs := summary.findings
}

# A scan with no roots scanned nothing (govulncheck.go ScanRoots); its empty
# findings list is not a clean result.
scanned {
	roots := field(summary, "scanRoots", null)
	is_array(roots)
	count(roots) > 0
}

scan_readable {
	is_array(scan_findings)
	is_array(field(pred, "report", []))
	not unnamed_finding
	counts_agree
	scanned
}

# The attestor writes one finding per OSV id and counts each as reachable or
# not, and totalFindings counts every trace tier, so it is at least that and
# zero only when there are none. A list that disagrees with its own counts
# (findings null while reachableCount says 3) is not a clean scan.
count_fields_numeric {
	is_number(field(summary, "reachableCount", null))
	is_number(field(summary, "unreachableCount", null))
	is_number(field(summary, "totalFindings", null))
}

counts_agree {
	count_fields_numeric
	n := count(scan_findings)
	n == summary.reachableCount + summary.unreachableCount
	count([f | f := scan_findings[_]; field(f, "reachable", false) == true]) == summary.reachableCount
	summary.totalFindings >= n
	n > 0
}

counts_agree {
	count_fields_numeric
	count(scan_findings) == 0
	summary.reachableCount == 0
	summary.unreachableCount == 0
	summary.totalFindings == 0
}

valid_id(id) { is_string(id); id != "" }

unnamed_finding { f := scan_findings[_]; not valid_id(field(f, "osvId", null)) }

finding_ids[id] = names {
	f := scan_findings[_]
	id := f.osvId
	names := {id} | {a | m := field(pred, "report", [])[_]; o := field(m, "osv", {}); field(o, "id", "") == id; a := field(o, "aliases", [])[_]; is_string(a); a != ""}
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
