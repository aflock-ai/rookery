#!/bin/sh
# score_sealed_wrapper.sh HOST:/path/to/cilock [NOTE]      (run by vhclimb ONLY, from the Mac)
# Ships this harness directory and the cilock binary to hz-01 through `jade fleet exec mint-hz-01` (audited),
# runs sealed/score_sealed_hz01.sh there, prints its AGGREGATES ONLY. The cilock binary is relayed through this
# machine: scp in, then a plain TCP send (python3 stdlib, so macOS and Linux behave the same; nc flavours differ)
# to a listener that jade fleet exec started on hz-01. On any failure before the scorer ran, the listener unit is
# stopped so nothing is left waiting on hz-01. No sealed bytes ever come back.
#   HOST may be root@100.107.161.127 (crawl box) or root@100.109.219.90 (mint-x86-2).
#   TRACECHECK_SELFTEST=1 sends a 1 MiB random file instead of a cilock and stops after the transfer check.
set -eu
SRC=$1; NOTE=${2:-}
HERE=$(cd "$(dirname "$0")/.." && pwd)
HZ=100.74.171.81; PORT=${TRACECHECK_PORT:-47011}; DST=/srv/forge/holdout/tracebench
T=$(mktemp -d)
UNIT=""
cleanup() {
    rc=$?
    if [ -n "$UNIT" ] && [ "${SCORED:-0}" != 1 ]; then
        jade fleet exec mint-hz-01 -- sh -c "systemctl stop '$UNIT' 2>/dev/null; systemctl reset-failed '$UNIT' 2>/dev/null; echo listener-stopped" >/dev/null 2>&1 || true
    fi
    rm -rf "$T"
    exit $rc
}
trap cleanup EXIT INT TERM
if [ "${TRACECHECK_SELFTEST:-0}" = 1 ]; then
    head -c 1048576 /dev/urandom > "$T/cilock"
else
    scp -q "$SRC" "$T/cilock"
fi
CLSHA=$(shasum -a 256 "$T/cilock" | cut -c1-64)
UNIT="tbharn-recv-$CLSHA"
# Only what the scorer runs ships, never the tests or docs: the archive travels inline in one sh -c argument, and Linux
# refuses any single argument over 128 KiB (E2BIG, exit 126 on hz-01). The whole directory outgrew that on 2026-11-12.
COPYFILE_DISABLE=1 tar czf "$T/h.tgz" -C "$HERE" --exclude='__pycache__' ./tracecheck.py ./manifest.py ./oracle.py ./dims.json \
    ./scenarios/scen.c ./scenarios/manifest.h ./scenarios/py ./splits ./sealed/score_sealed_hz01.sh
base64 < "$T/h.tgz" | tr -d '\n' > "$T/h.b64"
# listener: one connection, the whole stream into a .part file, renamed only when the sender closed cleanly
jade fleet exec mint-hz-01 -- sh -c "mkdir -p $DST/bin && systemd-run --unit=$UNIT --collect sh -c 'nc -l -d -p $PORT > $DST/bin/cilock-$CLSHA.part && mv $DST/bin/cilock-$CLSHA.part $DST/bin/cilock-$CLSHA && chmod 700 $DST/bin/cilock-$CLSHA' >/dev/null 2>&1; echo listener" >/dev/null
python3 - "$HZ" "$PORT" "$T/cilock" <<'PY'
import socket, sys, time
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
last = None
for attempt in range(20):            # the unit needs a moment to open the port
    try:
        s = socket.create_connection((host, port), timeout=10)
        break
    except OSError as e:
        last = e
        time.sleep(1)
else:
    sys.exit(f"listener on {host}:{port} never answered: {last}")
with open(path, "rb") as f, s:
    s.settimeout(120)
    s.sendfile(f)
    s.shutdown(socket.SHUT_WR)   # EOF to the listener; nc exits and the .part is renamed
    s.recv(1)                    # wait for the listener to close its side
PY
# The remote check's exit status decides, not a filter over its output: a pipeline into grep would report grep's
# status, and grep matches "mismatch" too, so set -e would never see the failure.
XFER=$(jade fleet exec mint-hz-01 -- sh -c "for i in 1 2 3 4 5 6 7 8 9 10; do [ -f $DST/bin/cilock-$CLSHA ] && break; sleep 2; done; [ \"\$(sha256sum $DST/bin/cilock-$CLSHA | cut -c1-64)\" = $CLSHA ] && echo TRANSFER_OK || { echo 'cilock sha mismatch on hz-01' >&2; exit 3; }" 2>&1) || XRC=$?
printf '%s\n' "$XFER" | grep -E "TRANSFER_OK|mismatch" || true
if [ "${XRC:-0}" != 0 ] || ! printf '%s\n' "$XFER" | grep -q "TRANSFER_OK"; then
    echo "cilock transfer to hz-01 did not verify (exit ${XRC:-0}); not scoring" >&2
    exit 3
fi
if [ "${TRACECHECK_SELFTEST:-0}" = 1 ]; then
    SCORED=1
    echo "selftest: transfer verified for $CLSHA; file left at $DST/bin/cilock-$CLSHA (1 MiB random)"
    exit 0
fi
HB64=$(cat "$T/h.b64")
# NOTE is free text: it crosses to hz-01 as base64 (only [A-Za-z0-9+/=], safe inside single quotes) and is decoded
# there, so no quote or ; in it can end the string and run as root.
NB64=$(printf '%s' "$NOTE" | base64 | tr -d '\n')
SCORED=1
# Same rule as the transfer check: the scorer's exit status decides, the filter only trims fleet chatter.
SCORE_RC=0
# The scorer runs as root: it and its harness archive live in a fresh directory mktemp -d makes (root's, mode 0700),
# never a fixed path under /tmp, which any local user could pre-create and swap the script in before sh opens it, and
# never a shared $DST/in, which an overlapping run would overwrite between the scorer's extract and its hash.
SCORE=$(jade fleet exec mint-hz-01 -- sh -c "set -e; umask 077; X=\$(mktemp -d); trap 'rm -rf \"\$X\"' EXIT; printf '%s' '$HB64' > \"\$X/harness.b64\"; base64 -d < \"\$X/harness.b64\" | tar xzf - -C \"\$X\" 2>/dev/null ./sealed/score_sealed_hz01.sh; sh \"\$X/sealed/score_sealed_hz01.sh\" \"\$X/harness.b64\" $DST/bin/cilock-$CLSHA \"\$(printf '%s' '$NB64' | base64 -d)\"" 2>&1) || SCORE_RC=$?
if [ "$SCORE_RC" != 0 ]; then
    # A failing scorer's output can carry sealed diagnostics: pass on only its own fixed status lines.
    printf '%s\n' "$SCORE" | grep '^score_sealed: ' >&2 || true
    echo "sealed scorer on hz-01 failed (exit $SCORE_RC)" >&2
    exit "$SCORE_RC"
fi
printf '%s\n' "$SCORE" | grep -v '^fleet:' || true
