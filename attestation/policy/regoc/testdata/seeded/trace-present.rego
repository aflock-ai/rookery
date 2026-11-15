package trace_present

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

procs := object.get(pred, "processes", null)

paths := object.get(pred, "paths", [])

traced {
	is_array(procs)
	count(procs) > 0
	is_array(paths)
	not untyped_process
}

untyped_process { p := procs[_]; not is_object(p) }

path_at(i) = x { x := paths[i] }

# A record whose path index the paths table does not resolve names nothing
# a rule could judge: unreadable evidence, never an empty path.
unresolved(i) { not paths[i] }

# A collection field that is present but not an array has no elements for
# the rules to iterate, so a boolean there would hide every record.
not_array(x, k) { v := object.get(x, k, []); not is_array(v) }

pid(p) = x { x := object.get(p, "processid", "unknown") }

# A "." or ".." segment or an empty one: a prefix test is on the text, so
# /work/../etc would pass a /work/ prefix and /etc/ssl/certs/../private a
# certificate store's.
unnormalized(x) { contains(x, "/../") }

unnormalized(x) { endswith(x, "/..") }

unnormalized(x) { contains(x, "/./") }

unnormalized(x) { endswith(x, "/.") }

unnormalized(x) { contains(x, "//") }

deny[msg] {
	not traced
	msg := "untraced evidence: command-run carries no processes; record the step with cilock run --trace"
}
