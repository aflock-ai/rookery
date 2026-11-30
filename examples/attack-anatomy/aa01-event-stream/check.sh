#!/usr/bin/env bash
# check.sh: rerun run.sh and diff the verdicts and exit codes against expected/.
# Keys differ on every run, so signatures and key ids are never compared. Two checks:
#   1. regenerate: run.sh into a temp dir; run.log (verdict lines, digests, install result) and
#      all three verify.rc files must equal expected/.
#   2. replay: verify the COMMITTED evidence (expected/ attestations, signed policy and public
#      keys) with the same commands; it must still pass for legit and fail for both attack cases.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CILOCK=${CILOCK:-cilock}
EXP=$HERE/expected
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT
fail=0

OUT=$NEW "$HERE/run.sh" > /dev/null
for f in run.log legit/verify.rc attack/verify.rc attack-self-reviewed/verify.rc; do
  if diff -u "$EXP/$f" "$NEW/$f"; then echo "ok   regenerate: $f"; else echo "FAIL regenerate: $f"; fail=1; fi
done

replay() { # replay NAME TGZ WANT_RC [EXTRA_ATTESTATION]
  local rc=0 extra=()
  [ -n "${4:-}" ] && extra=(-a "$EXP/$4")
  "$CILOCK" verify "$EXP/$1/$2" -p "$EXP/policy.signed.json" -k "$EXP/policy-owner.pub" \
    -a "$EXP/legit/review-attestation.json" -a "$EXP/legit/attestation.json" -a "$EXP/attack/attestation.json" \
    ${extra[@]+"${extra[@]}"} --offline > /dev/null 2>&1 || rc=$?
  if { [ "$3" = 0 ] && [ "$rc" = 0 ]; } || { [ "$3" != 0 ] && [ "$rc" != 0 ]; }; then
    echo "ok   replay: $1 exit code $rc"
  else
    echo "FAIL replay: $1 exit code $rc"; fail=1
  fi
}
replay legit event-stream-standin-3.3.5.tgz 0
replay attack event-stream-standin-3.3.6.tgz 1
replay attack event-stream-standin-3.3.6.tgz 1 attack-self-reviewed/attestation.json

[ "$fail" = 0 ] && echo "check: PASS" || { echo "check: FAIL"; exit 1; }
