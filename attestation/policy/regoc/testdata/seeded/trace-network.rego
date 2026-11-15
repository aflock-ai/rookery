package trace_network

pred := object.get(input, "attestation", input)

field(x, k, d) = v { is_object(x); v := object.get(x, k, d) } else = d

allowed := {a | a := ["10.0.0.53","172.16.4.10"][_]}

allowlist := sort([a | allowed[a]])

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

connection[c] {
	p := procs[_]
	c := object.get(object.get(p, "network", {}), "connections", [])[_]
}

lookup[d] {
	p := procs[_]
	d := object.get(object.get(p, "network", {}), "dnsLookups", [])[_]
}

internet(c) { object.get(c, "family", "") != "AF_UNIX" }

# The address is what the kernel connected to. The SNI hostname is whatever
# the client wrote into its ClientHello, and the trace binds it to nothing
# (a DNS lookup records only the server asked), so it admits nothing and is
# reported for the reader. Only an IP address names a destination: the
# attestor's "(host-not-observable)" placeholder, or any other string, admits
# nothing whatever the allowlist says.
ip_like(a) { regex.match("^[0-9.]+$", a) }

ip_like(a) { contains(a, ":"); regex.match("^[0-9a-fA-F:.]+$", a) }

permitted_address(a) { ip_like(a); allowed[a] }

permitted(c) { permitted_address(object.get(c, "address", "")) }

deny[msg] {
	traced
	p := procs[_]
	k := ["connections", "dnsLookups"][_]
	not_array(object.get(p, "network", {}), k)
	msg := sprintf("unreadable evidence: process %v's network.%v is not an array", [pid(p), k])
}

deny[msg] {
	traced
	c := connection[_]
	internet(c)
	not permitted(c)
	msg := sprintf("network: %v to %v port %v (SNI %v, client-asserted) is not in the allowlist %v", [object.get(c, "syscall", "a connection"), object.get(c, "address", "an unobserved address"), object.get(c, "port", 0), object.get(c, "hostname", "none"), allowlist])
}

deny[msg] {
	traced
	d := lookup[_]
	not permitted_address(object.get(d, "serverAddress", ""))
	msg := sprintf("network: DNS lookup via %v is not in the allowlist %v", [object.get(d, "serverAddress", "an unknown server"), allowlist])
}
