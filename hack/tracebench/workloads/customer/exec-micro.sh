# Per-exec tracing cost by executable size: 200 execs of /bin/true (small), then 200 of gcc's cc1plus
# (tens of MB) with --version. Each half's wall time goes to /tmp/exec-micro.txt, labelled by mode.
setup() { :; }
run() {
    cc1=$(gcc -print-prog-name=cc1plus)
    t0=$(date +%s.%N)
    for i in $(seq 1 200); do /bin/true; done
    t1=$(date +%s.%N)
    for i in $(seq 1 200); do "$cc1" --version >/dev/null 2>&1 </dev/null; done
    t2=$(date +%s.%N)
    echo "${TB_MODE:-?} small $(echo "$t1 - $t0" | bc) big $(echo "$t2 - $t1" | bc)" >>/tmp/exec-micro.txt
}
