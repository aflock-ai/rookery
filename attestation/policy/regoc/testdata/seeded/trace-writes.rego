package trace_writes

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

prefixes := ["/home/runner/work/app/app/","/tmp/","/dev/null"]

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

file_ops(p) = ops { ops := object.get(p, "fileOps", {}) }

touched[x] { p := procs[_]; w := object.get(file_ops(p), "writes", [])[_]; x := object.get(w, "path", "") }

touched[x] { p := procs[_]; r := object.get(file_ops(p), "renames", [])[_]; x := object.get(r, "oldPath", "") }

touched[x] { p := procs[_]; r := object.get(file_ops(p), "renames", [])[_]; x := object.get(r, "newPath", "") }

touched[x] { p := procs[_]; d := object.get(file_ops(p), "deletes", [])[_]; x := object.get(d, "path", "") }

touched[x] { p := procs[_]; c := object.get(file_ops(p), "permChanges", [])[_]; x := object.get(c, "path", "") }

touched[x] { p := procs[_]; f := object.get(p, "writtenFiles", [])[_]; x := path_at(object.get(f, "pathId", -1)) }

deny[msg] {
	traced
	p := procs[_]
	k := ["writes", "renames", "deletes", "permChanges"][_]
	not_array(file_ops(p), k)
	msg := sprintf("unreadable evidence: process %v's fileOps.%v is not an array", [pid(p), k])
}

deny[msg] {
	traced
	p := procs[_]
	not_array(p, "writtenFiles")
	msg := sprintf("unreadable evidence: process %v's writtenFiles is not an array", [pid(p)])
}

deny[msg] {
	traced
	p := procs[_]
	f := object.get(p, "writtenFiles", [])[_]
	i := object.get(f, "pathId", -1)
	unresolved(i)
	msg := sprintf("unreadable evidence: process %v wrote path index %v, which the trace does not record", [pid(p), i])
}

inside(x) { pre := prefixes[_]; startswith(x, pre) }

in_git(x) { contains(x, "/.git/") }

in_git(x) { endswith(x, "/.git") }

deny[msg] {
	traced
	x := touched[_]
	not is_string(x)
	msg := sprintf("unreadable evidence: a traced write path is %v, not a string", [x])
}

# A relative path names no destination the prefix and .git tests could judge.
deny[msg] {
	traced
	x := touched[_]
	is_string(x)
	not startswith(x, "/")
	msg := sprintf("writes: %v is not an absolute path", [x])
}

deny[msg] {
	traced
	x := touched[_]
	is_string(x)
	not inside(x)
	msg := sprintf("writes: %v was modified outside the allowed paths %v", [x, prefixes])
}

deny[msg] {
	traced
	x := touched[_]
	is_string(x)
	unnormalized(x)
	msg := sprintf("writes: %v is not normalized", [x])
}

deny[msg] {
	traced
	x := touched[_]
	is_string(x)
	in_git(x)
	msg := sprintf("writes: %v is inside .git", [x])
}
