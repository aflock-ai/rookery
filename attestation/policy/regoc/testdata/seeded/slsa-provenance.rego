package slsa_provenance

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

deps := object.get(object.get(pred, "buildDefinition", {}), "resolvedDependencies", null)

readable { is_array(deps) }

deny[msg] {
	not readable
	msg := "unreadable evidence: slsa needs buildDefinition.resolvedDependencies"
}

deny[msg] {
	readable
	count(deps) < 1
	msg := "slsa: the provenance names no build inputs"
}

hex_digest(v) {
	is_string(v)
	regex.match("^[0-9a-f]{32,}$", v)
}

bad_digest_entry(dg) { v := dg[_]; not hex_digest(v) }

digest_ok(dg) {
	is_object(dg)
	count(dg) > 0
	not bad_digest_entry(dg)
}

deny[msg] {
	readable
	d := deps[_]
	not digest_ok(object.get(d, "digest", null))
	msg := sprintf("slsa: build input %v has no digest (want at least one algorithm with a lowercase hex value, every value valid)", [object.get(d, "uri", object.get(d, "name", "unnamed"))])
}
