#!/bin/sh
# score_sealed_hz01.sh HARNESS_TGZ_B64_FILE CILOCK_BIN NOTE   (runs ON hz-01 as root, started by jade fleet exec)
# Scores the SEALED tracecheck split against one cilock binary and prints AGGREGATES ONLY (family x column table,
# silent-loss and false-complete totals). Appends one ledger line. Never prints a path from a sealed case.
# Exit codes: 2 bad arguments, 5 missing prerequisite, 6 harness build failed, 7 no case ran, 8 a split or rescore
# failed or a sealed case has no verdict. A zero table is never printed and no ledger line is written for any of those.
set -eu
D=${TRACECHECK_SEALED_DIR:-/srv/forge/holdout/tracebench}   # overridden only by test_score_sealed.py
HB64=$1; CL=$2; NOTE=${3:-}
# The note lands in one ledger.tsv row: a tab or newline in it would split that row into extra columns or rows.
NOTE=$(printf '%s' "$NOTE" | tr '\t\n\r' '   ')
[ -s "$CL" ] || { echo "cilock binary missing: $CL" >&2; exit 2; }
# Prerequisites (apt: gcc musl-tools gcc-multilib python3 openssl); python >= 3.10; eBPF needs root.
missing=""
for t in gcc musl-gcc python3 openssl; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
# The -m32 probe compiles in a private directory: this runs as root, and a fixed /tmp path is any local user's to plant.
M=$(mktemp -d)
printf 'int main(void){return 0;}' > "$M/m32.c"; gcc -m32 -o "$M/m32" "$M/m32.c" >/dev/null 2>&1 || missing="$missing gcc-multilib(-m32)"
rm -rf "$M"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null || missing="$missing python3>=3.10"
[ "$(id -u)" = 0 ] || missing="$missing root"
if [ -n "$missing" ]; then echo "score_sealed: missing prerequisites:$missing (apt-get install gcc musl-tools gcc-multilib python3 openssl)" >&2; exit 5; fi
STAMP=$(date -u +%Y%m%dT%H%M%SZ); CLSHA=$(sha256sum "$CL" | cut -c1-64)
# Every mutable artifact is this run's own (mktemp), so runs that overlap, or start in the same second, never extract,
# compile or score into each other's directories. The harness is hashed before it is extracted, from the caller's
# private copy.
HSHA=$(sha256sum "$HB64" | cut -c1-64)
mkdir -p "$D/harness" "$D/runs"
H=$(mktemp -d "$D/harness/$STAMP.XXXXXX"); base64 -d < "$HB64" | tar xzf - -C "$H" 2>/dev/null
cd "$H" && python3 tracecheck.py build >"$H/build.log" 2>&1 || { echo "score_sealed: harness build FAILED, see $H/build.log" >&2; tail -20 "$H/build.log" >&2; exit 6; }
# sealed families are compiled against THIS harness's scen.c/manifest.h, in a private copy: the shared directory is
# only read. The compiler's output quotes sealed source, so it stays in a log here and only the fixed line goes back.
S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
cp -R "$D/sealed-families/." "$S/" && cp "$H/scenarios/scen.c" "$H/scenarios/manifest.h" "$S/" \
  && (cd "$S" && gcc -O1 -w -pthread -o scen_sealed scen_sealed.c) >"$H/sealed-build.log" 2>&1 \
  || { echo "score_sealed: sealed families FAILED to build, see $H/sealed-build.log on hz-01" >&2; exit 6; }
R=$(mktemp -d "$D/runs/$STAMP-${CLSHA%"${CLSHA#????????}"}.XXXXXX")
EXTRA=$(python3 -c "import json;print(','.join(json.load(open('$D/sealed_extra.json'))['families']))") || { echo "score_sealed: cannot read $D/sealed_extra.json" >&2; exit 6; }
export TRACECHECK_WORKROOT=/var/tmp TRACECHECK_EXTRA_FAMILIES="$EXTRA"
# Every step's exit status counts: a split or rescore that failed is never scored from what the other one left.
FAILED=""
python3 tracecheck.py split --split sealed --split-path "$D/sealed.json" --cilock "$CL" --out "$R" --column "$(uname -r)" >"$R/driver.log" 2>&1 || FAILED="$FAILED split(sealed.json)=$?"
python3 tracecheck.py split --split sealed --split-path "$D/sealed_extra.json" --cilock "$CL" --out "$R" --column "$(uname -r)" --scen-bin "$S/scen_sealed" >>"$R/driver.log" 2>&1 || FAILED="$FAILED split(sealed_extra.json)=$?"
python3 tracecheck.py rescore "$R" >>"$R/driver.log" 2>&1 || FAILED="$FAILED rescore=$?"
RUNS=$(ls -d "$R"/*/ 2>/dev/null | wc -l | tr -d ' ')
EXPECT=$(python3 -c "import json;print(len(json.load(open('$D/sealed.json'))['cases'])+len(json.load(open('$D/sealed_extra.json'))['cases']))")
# driver.log names sealed cases, paths and inputs: it stays on hz-01 and is never printed, only pointed at.
if [ "$RUNS" -eq 0 ]; then echo "score_sealed: NO CASE RAN (expected about $EXPECT); see $R/driver.log on hz-01" >&2; exit 7; fi
if [ -n "$FAILED" ]; then echo "score_sealed: step FAILED:$FAILED; nothing scored, see $R/driver.log on hz-01" >&2; exit 8; fi
# Every case in both splits needs a verdict.json in R (an ERROR verdict is the explicit failure record). Counts only:
# a sealed case id is never printed.
MISSING=$(python3 - "$R" "$D/sealed.json" "$D/sealed_extra.json" <<'PY'
import glob, json, os, sys
seen = set()
for p in glob.glob(os.path.join(sys.argv[1], "**", "verdict.json"), recursive=True):
    try:
        seen.add(json.load(open(p)).get("case"))
    except (OSError, ValueError):
        pass
want = {c["id"] for s in sys.argv[2:] for c in json.load(open(s))["cases"]}
print(len(want - seen))
PY
) || { echo "score_sealed: cannot check case coverage in $R" >&2; exit 8; }
if [ "$MISSING" != 0 ]; then echo "score_sealed: $MISSING of $EXPECT sealed cases have no verdict; nothing scored, see $R/driver.log" >&2; exit 8; fi
echo "SEALED tracecheck  cilock=$CLSHA  harness=$HSHA  kernel=$(uname -r)  runs=$RUNS (cases in split: $EXPECT)"
python3 tracecheck.py report "$R" --json "$R/aggregate.json"
AGG=$(python3 -c "
import json;rows=json.load(open('$R/aggregate.json'))
print('n=%d PASS=%d PASS_GAP=%d FAIL=%d SILENT_LOSS=%d FALSE_COMPLETE=%d'%(sum(r['n'] for r in rows),sum(r['PASS'] for r in rows),sum(r['PASS_GAP'] for r in rows),sum(r['FAIL'] for r in rows),sum(r['SILENT_LOSS'] for r in rows),sum(r['FALSE_COMPLETE'] for r in rows)))")
printf '%s\tscore\t%s\t%s\t%s %s\n' "$STAMP" "$HSHA" "$CLSHA" "$AGG" "$NOTE" >> "$D/ledger.tsv"
echo "$AGG"
