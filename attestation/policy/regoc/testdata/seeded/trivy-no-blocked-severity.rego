package trivy_blocked_severity

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

blocked := ["critical","high"]

by := object.get(object.get(pred, "summary", {}), "bySeverity", null)

readable { is_object(by) }

deny[msg] {
	not readable
	msg := "unreadable evidence: trivy needs summary.bySeverity"
}

deny[msg] {
	readable
	s := blocked[_]
	n := object.get(object.get(by, s, {}), "fail", 0)
	not is_number(n)
	msg := sprintf("unreadable evidence: trivy bySeverity.%v.fail is not a number", [s])
}

deny[msg] {
	readable
	s := blocked[_]
	n := object.get(object.get(by, s, {}), "fail", 0)
	is_number(n)
	n < 0
	msg := sprintf("unreadable evidence: trivy bySeverity.%v.fail is %v, not a count", [s, n])
}

deny[msg] {
	readable
	s := blocked[_]
	n := object.get(object.get(by, s, {}), "fail", 0)
	is_number(n)
	n > 0
	msg := sprintf("trivy: %v failed %v finding(s); this rule blocks every finding at %v", [n, s, blocked])
}
