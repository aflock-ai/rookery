package secretscan_no_findings

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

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
