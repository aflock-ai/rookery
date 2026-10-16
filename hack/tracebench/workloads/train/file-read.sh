# Read 4000 small files: stresses the tracer's per-open cost and hashing.
# Not 20000: at 20000 opened files the receipt is 7.1 MiB and cilock refuses to sign it (4 MiB limit), with
# the command lines already batched (2026-10-12). That limit is a finding of its own, not a workload knob.
setup() {
    for d in $(seq 0 19); do
        mkdir -p "tree/d$d"
        for f in $(seq 0 199); do printf 'file %d %d\n' "$d" "$f" >"tree/d$d/f$f.txt"; done
    done
}
run() {
    # Batches of 200: one `cat` with 20000 paths makes a command line cilock records verbatim, and the
    # receipt then exceeds the 4 MiB signing limit (measured 2026-10-12: 6.0 MiB, refused).
    find tree -type f -print0 | sort -z | xargs -0 -n 200 cat >all.txt
}
