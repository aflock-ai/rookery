#!/usr/bin/env bash
# check.sh: rerun run.sh and diff the verdicts and exit codes against expected/.
# Keys differ on every run, so signatures and key ids are never compared. Two checks:
#   1. regenerate: run.sh into a temp dir; run.log (reviewed tree hash, digests, verdict lines, ship
#      result) and all three verify.rc files must equal expected/.
#   2. replay: verify the COMMITTED evidence (expected/ attestations, signed policy and public
#      key) with the same commands; legit and the compile-time case must pass, attack must fail.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CILOCK=${CILOCK:-cilock}
EXP=$HERE/expected
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT
fail=0
ART=ccleaner-standin-5.33.6162.bin

OUT=$NEW "$HERE/run.sh" > /dev/null
for f in run.log legit/verify.rc attack/verify.rc limit/verify.rc; do
  if diff -u "$EXP/$f" "$NEW/$f"; then echo "ok   regenerate: $f"; else echo "FAIL regenerate: $f"; fail=1; fi
done

replay() { # replay NAME WANT_RC
  local rc=0
  "$CILOCK" verify "$EXP/$1/$ART" -p "$EXP/policy.signed.json" -k "$EXP/policy-owner.pub" \
    -a "$EXP/legit/attestation.json" -a "$EXP/attack/attestation.json" -a "$EXP/limit/attestation.json" \
    --offline > /dev/null 2>&1 || rc=$?
  if { [ "$2" = 0 ] && [ "$rc" = 0 ]; } || { [ "$2" != 0 ] && [ "$rc" != 0 ]; }; then
    echo "ok   replay: $1 exit code $rc"
  else
    echo "FAIL replay: $1 exit code $rc"; fail=1
  fi
}
replay legit 0
replay attack 1
replay limit 0

[ "$fail" = 0 ] && echo "check: PASS" || { echo "check: FAIL"; exit 1; }
