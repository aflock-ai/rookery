#!/bin/sh
# tracecheck CI subset: the DEV core families on the host kernel, glibc-dynamic + musl-static, <= 10 minutes.
# Needs root (eBPF), gcc, musl-tools, openssl, python3. Usage: ci.sh CILOCK_BIN OUT_DIR [BASELINE_ROWS_JSON]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
CL=$1; OUT=$2; BASE=${3:-}
python3 "$HERE/tracecheck.py" build --variants glibc-dynamic musl-static >/dev/null
if [ -n "$BASE" ]; then python3 "$HERE/tracecheck.py" ci --cilock "$CL" --out "$OUT" --baseline "$BASE"; else python3 "$HERE/tracecheck.py" ci --cilock "$CL" --out "$OUT"; fi
