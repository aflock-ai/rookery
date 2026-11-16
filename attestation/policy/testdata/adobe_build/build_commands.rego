package adobe.sekhmetws.build_commands

# Input: the command-run record of the traced Maven build.
# Rule: only approved programs run during the build. The trace records every program that the build
# starts (execve), with its path, its parent and its command line. A program that is not on the list
# (for example curl, wget, nc, or a script that a plugin downloads) fails the policy and is named.
# make-policy.py --allow-programs replaces this list.
allowed := ["mvn", "java", "sh", "cat"]

deny[msg] {
    p := object.get(input, "processes", [])[_]
    i := object.get(p, "execPathId", -1)
    i >= 0
    exe := input.paths[i]
    not approved(exe)
    msg := sprintf("UNAPPROVED COMMAND: pid %v ran %v during the build. Command line: %v",
        [p.processid, exe, cmdline(p)])
}

approved(exe) {
    parts := split(exe, "/")
    allowed[_] == parts[count(parts) - 1]
}

cmdline(p) := input.cmdlines[i] {
    i := object.get(p, "cmdlineId", -1)
    i >= 0
}

cmdline(p) := "unknown" {
    object.get(p, "cmdlineId", -1) < 0
}
