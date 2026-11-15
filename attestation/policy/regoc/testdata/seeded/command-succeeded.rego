package commandrun_succeeded

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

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
