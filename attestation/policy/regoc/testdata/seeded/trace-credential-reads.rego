package trace_credential_reads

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

opened[x] { p := procs[_]; f := object.get(p, "openedFiles", [])[_]; x := path_at(object.get(f, "pathId", -1)) }

opened[x] { p := procs[_]; u := object.get(p, "unhashedOpens", [])[_]; x := path_at(object.get(u, "pathId", -1)) }

deny[msg] {
	traced
	p := procs[_]
	k := ["openedFiles", "unhashedOpens"][_]
	not_array(p, k)
	msg := sprintf("unreadable evidence: process %v's %v is not an array", [pid(p), k])
}

deny[msg] {
	traced
	p := procs[_]
	k := ["openedFiles", "unhashedOpens"][_]
	f := object.get(p, k, [])[_]
	i := object.get(f, "pathId", -1)
	unresolved(i)
	msg := sprintf("unreadable evidence: process %v opened path index %v, which the trace does not record", [pid(p), i])
}

credential_dirs := ["/.ssh/", "/.aws/", "/.config/gcloud/", "/.azure/", "/.gnupg/", "/.docker/config.json", "/.kube/config", "/.netrc", "/.git-credentials", "/.npmrc", "/.pypirc"]

# The public certificate stores only: /etc/ssl/private and the like hold
# keys. A directory exempts a normalized path under it; a bundle file is
# matched exactly, so /etc/ssl/cert.pem.key is a key.
system_ca_dirs := ["/etc/ssl/certs/", "/etc/pki/tls/certs/", "/etc/pki/ca-trust/", "/usr/share/ca-certificates/", "/private/etc/ssl/certs/", "/usr/local/etc/openssl/certs/", "/usr/local/etc/openssl@3/certs/", "/usr/local/etc/ca-certificates/", "/opt/homebrew/etc/openssl@3/certs/", "/opt/homebrew/etc/ca-certificates/"]

system_ca_files := ["/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem", "/usr/local/etc/openssl/cert.pem", "/usr/local/etc/openssl@3/cert.pem", "/opt/homebrew/etc/openssl@3/cert.pem"]

system_store(x) { startswith(x, system_ca_dirs[_]); not unnormalized(x) }

system_store(x) { x == system_ca_files[_] }

sensitive(x) { contains(x, credential_dirs[_]) }

sensitive(x) { endswith(x, ".pem"); not system_store(x) }

sensitive(x) { endswith(x, ".key"); not system_store(x) }

sensitive(x) { contains(x, "/id_rsa") }

sensitive(x) { contains(x, "/id_ed25519") }

sensitive(x) { contains(x, "/id_ecdsa") }

deny[msg] {
	traced
	x := opened[_]
	not is_string(x)
	msg := sprintf("unreadable evidence: a traced open path is %v, not a string", [x])
}

# A path with a "." or ".." segment, or a relative one, resolves to a file
# none of the substring checks see.
deny[msg] {
	traced
	x := opened[_]
	is_string(x)
	not normalized_absolute(x)
	msg := sprintf("reads: %v is not a normalized absolute path", [x])
}

normalized_absolute(x) { startswith(x, "/"); not unnormalized(x) }

deny[msg] {
	traced
	x := opened[_]
	is_string(x)
	sensitive(x)
	msg := sprintf("reads: a traced process opened %v, a credential path", [x])
}
