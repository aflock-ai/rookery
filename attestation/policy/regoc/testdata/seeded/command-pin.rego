package commandrun_pinned

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

expected := ["go","test","./..."]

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
