#!/usr/bin/env bash
# check.sh: rerun run.sh and diff the verdicts and exit codes against expected/.
# Keys differ on every run, so signatures and key ids are never compared. Two checks:
#   1. regenerate: run.sh into a temp dir; run.log (digests, verdict lines, install result) and
#      all four verify.rc files must equal expected/.
#   2. replay: verify the COMMITTED evidence (expected/ records, signed policy and public key)
#      with the same commands; legit and the stolen-keys case must pass, both attack cases fail.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CILOCK=${CILOCK:-cilock}
EXP=$HERE/expected
NEW=$(mktemp -d)
trap 'rm -rf "$NEW"' EXIT
fail=0
ART=liveupdate-standin.bin

OUT=$NEW "$HERE/run.sh" > /dev/null
for f in run.log legit/verify.rc attack/verify.rc attack-signed/verify.rc limit/verify.rc; do
  if diff -u "$EXP/$f" "$NEW/$f"; then echo "ok   regenerate: $f"; else echo "FAIL regenerate: $f"; fail=1; fi
done

STORE=()
for f in legit/build-attestation.json legit/attestation.json attack/attestation.json \
         limit/build-attestation.json limit/attestation.json; do
  STORE+=(-a "$EXP/$f")
done
replay() { # replay NAME ARTIFACT_DIR WANT_RC [EXTRA_ATTESTATION]
  local rc=0 extra=()
  [ -n "${4:-}" ] && extra=(-a "$EXP/$4")
  "$CILOCK" verify "$EXP/$2/$ART" -p "$EXP/policy.signed.json" -k "$EXP/policy-owner.pub" \
    "${STORE[@]}" ${extra[@]+"${extra[@]}"} --offline > /dev/null 2>&1 || rc=$?
  if { [ "$3" = 0 ] && [ "$rc" = 0 ]; } || { [ "$3" != 0 ] && [ "$rc" != 0 ]; }; then
    echo "ok   replay: $1 exit code $rc"
  else
    echo "FAIL replay: $1 exit code $rc"; fail=1
  fi
}
replay legit legit 0
replay attack attack 1
replay attack-signed attack 1 attack-signed/build-attestation.json
replay limit limit 0

[ "$fail" = 0 ] && echo "check: PASS" || { echo "check: FAIL"; exit 1; }
