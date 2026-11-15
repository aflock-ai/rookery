package sbom_inventory

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

sbom_format := object.get(pred, "_sbomFormat", "")

items = object.get(pred, "components", null) { sbom_format == "cyclonedx" }

items = object.get(pred, "packages", null) { sbom_format == "spdx" }

readable { is_array(items) }

deny[msg] {
	not readable
	msg := "unreadable evidence: sbom needs _sbomFormat cyclonedx with components[] or spdx with packages[]"
}

deny[msg] {
	readable
	count(items) < 1
	msg := "sbom: the SBOM lists no components"
}
