# 2000 short-lived processes: stresses the tracer's per-exec cost.
setup() { :; }
run() {
    for i in $(seq 1 2000); do /bin/true; done
    echo done >out.txt
}
