# Cold Go build of a generated 200-file module. The build cache lives in the run directory, which the
# harness deletes after every run, so each run is a cold compile (that is the point of this workload).
setup() {
    mkdir -p mod
    printf 'module bench\n\ngo 1.22\n' >mod/go.mod
    for i in $(seq 0 199); do
        { printf 'package main\n\n'
          for j in $(seq 0 29); do printf 'func f%d_%d(x int) int { return x*%d + %d }\n' "$i" "$j" "$((j + 1))" "$i"; done; } >"mod/u$i.go"
    done
    printf 'package main\n\nfunc main() { println(f0_0(1)) }\n' >mod/main.go
}
run() {
    # The harness runs under sudo, whose secure_path drops /usr/local/go/bin.
    PATH="/usr/local/go/bin:$PATH"
    # Go telemetry counters under the run user's config dir are read in some runs only (F0006): off.
    cd mod && GOTELEMETRY=off GOCACHE="$PWD/.gocache" GOFLAGS=-trimpath CGO_ENABLED=0 go build -gcflags=all=-dwarf=false -o app .
}
