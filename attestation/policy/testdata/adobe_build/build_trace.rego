package adobe.sekhmetws.build_trace

# Input: command-run attestation (v0.2) of `cilock run --step build --trace -- mvn ...`.
# Rule: Maven never writes into src/. Any process in the build that writes, renames or deletes a file under
# src/ is tampering with the build's own input, and the record names it (pid, program, command line).

deny[msg] {
    object.get(input, "exitcode", 1) != 0
    msg := sprintf("the build failed (exit code %v)", [object.get(input, "exitcode", null)])
}

deny[msg] {
    object.get(object.get(input, "summary", {}), "captureMode", "") != "trace"
    msg := "the build was not traced, so nothing can be said about who touched the source"
}

deny[msg] {
    p := object.get(input, "processes", [])[_]
    kind := ["writes", "renames", "deletes"][_]
    op := object.get(object.get(p, "fileOps", {}), kind, [])[_]
    path := touched(op)
    in_src(path)
    msg := sprintf("TAMPER: pid %v (%v, %v) did %v on %v during the build. Command line: %v",
        [p.processid, lookup(input.comms, p, "commId"), lookup(input.paths, p, "execPathId"),
         kind, path, lookup(object.get(input, "cmdlines", []), p, "cmdlineId")])
}

touched(op) := op.path
touched(op) := op.newPath

lookup(arr, p, key) := arr[i] {
    i := object.get(p, key, -1)
    i >= 0
}
lookup(arr, p, key) := "unknown (a thread of an earlier process)" {
    object.get(p, key, -1) < 0
}

# Rule 2: the same source file was read with two different contents during one build. Nothing in a Maven build
# rewrites src/, so a second version means something changed it mid-build. This catches a writer OUTSIDE the
# build's process tree (which the trace cannot name), even if it restores the file afterwards.
src_read[[pid, ref.pathId, ref.digestId]] {
    p := object.get(input, "processes", [])[_]
    pid := p.processid
    ref := object.get(p, "openedFiles", [])[_]
    ref.digestId >= 0
    in_src(input.paths[ref.pathId])
}

deny[msg] {
    a := src_read[_]
    b := src_read[_]
    a[1] == b[1]
    a[2] < b[2]
    msg := sprintf("TAMPER: %v was read with two different contents during the build (pid %v read sha256:%v, pid %v read sha256:%v). Something changed it while the build was running.",
        [input.paths[a[1]], a[0], substring(sha(a[2]), 0, 12), b[0], substring(sha(b[2]), 0, 12)])
}

sha(i) := object.get(object.get(input.digests[i], "digests", {}), "sha256", "?")

in_src(path) {
    regex.match(`(^|/)src/`, path)
}
