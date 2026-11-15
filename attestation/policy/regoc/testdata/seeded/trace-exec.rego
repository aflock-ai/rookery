package trace_exec

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

allowed := {a | a := ["/usr/local/go/bin/go","/usr/bin/git"][_]}

allowlist := sort([a | allowed[a]])

digests := object.get(pred, "digests", [])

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

exe_path(p) = x { i := object.get(p, "execPathId", -1); i >= 0; x := paths[i] }

exe_sha(p) = x { i := object.get(p, "exeDigestId", -1); i >= 0; x := digests[i].digests.sha256 }

program_sha(p) = x { i := object.get(p, "programDigestId", -1); i >= 0; x := digests[i].digests.sha256 }

# A path entry admits only a path and a digest entry only a sha256, so a
# digest record whose "sha256" is an allowed path admits nothing.
allowed_path(x) { startswith(x, "/"); allowed[x] }

allowed_sha(x) { regex.match("^[0-9a-f]{64}$", x); allowed[x] }

permitted(p) { allowed_path(exe_path(p)) }

permitted(p) { allowed_sha(exe_sha(p)) }

permitted(p) { allowed_sha(program_sha(p)) }

describe(p) = x { x := exe_path(p) }

describe(p) = "an unrecorded executable" { not exe_path(p) }

deny[msg] {
	traced
	p := procs[_]
	not permitted(p)
	msg := sprintf("exec: process %v ran %v, which is not in the allowlist %v", [object.get(p, "processid", "unknown"), describe(p), allowlist])
}
