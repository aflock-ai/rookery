package govulncheck_no_reachable

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

summary := field(pred, "summary", {})

findings = [] { summary.findings == null }

findings = fs {
	is_array(field(summary, "findings", null))
	fs := summary.findings
}

count_value(x) { is_number(x); x >= 0; floor(x) == x }

readable {
	count_value(field(summary, "reachableCount", null))
	count_value(field(summary, "unreachableCount", null))
	field(summary, "scanLevel", "") == "symbol"
	is_array(findings)
}

flagged(f) { is_boolean(field(f, "reachable", null)) }

deny[msg] {
	not readable
	msg := "unreadable evidence: govulncheck needs a symbol-level scan with nonnegative integer counts and a findings list"
}

deny[msg] {
	readable
	summary.reachableCount > 0
	msg := sprintf("govulncheck: %v vulnerabilities reachable from this code", [summary.reachableCount])
}

deny[msg] {
	readable
	f := findings[_]
	not flagged(f)
	msg := "unreadable evidence: a govulncheck finding has no reachable flag"
}

deny[msg] {
	readable
	f := findings[_]
	f.reachable == true
	msg := sprintf("govulncheck: %v is reachable from this code", [field(f, "osvId", "an unnamed vulnerability")])
}

deny[msg] {
	readable
	count(findings) != summary.reachableCount + summary.unreachableCount
	msg := "inconsistent evidence: govulncheck counts disagree with its findings list"
}
