package adobe.sekhmetws.build

# Input: the command-run record of `cilock run --step build --trace -- mvn -B clean install ...`.
deny[msg] {
    not is_number(object.get(input, "exitcode", null))
    msg := "no exit code recorded for the build"
}

deny[msg] {
    code := object.get(input, "exitcode", 0)
    code != 0
    msg := sprintf("the build failed (exit code %v)", [code])
}

deny[msg] {
    object.get(object.get(input, "summary", {}), "captureMode", "") != "trace"
    msg := "the build was not traced"
}

deny[msg] {
    object.get(input, "cmd", [""])[0] != "mvn"
    msg := sprintf("the build command was %v, not mvn", [object.get(input, "cmd", [])])
}

deny[msg] {
    not ran_java
    msg := "the trace does not show java (Maven) running"
}

ran_java {
    input.comms[_] == "java"
}
