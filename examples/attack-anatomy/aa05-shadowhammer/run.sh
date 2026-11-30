#!/usr/bin/env bash
# aa05-shadowhammer: re-enact a patched, validly signed update and show a cilock policy blocking it.
# Offline and deterministic. Everything here is inert: three tiny text "binaries", one marker line.
#
#   ./run.sh                 writes the evidence to ./out
#   OUT=expected ./run.sh    refreshes the committed expected/ directory
#
# Needs: cilock, openssl, sed, base64. Keys are throwaway and live in a temp dir that is deleted
# on exit; they are never written to $OUT.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CILOCK=${CILOCK:-cilock}
OUT=${OUT:-$HERE/out}
case $OUT in /*) ;; *) OUT=$PWD/$OUT ;; esac

# Clear OUT only when it is empty or this example's own earlier output (its .example names this
# example); never a directory another run or a person filled.
if [ -n "$(ls -A "$OUT" 2>/dev/null)" ] && [ "$(cat "$OUT/.example" 2>/dev/null)" != "$(basename "$HERE")" ]; then
  echo "refusing to clear $OUT: it is not empty and $OUT/.example does not name $(basename "$HERE")" >&2
  exit 2
fi
rm -rf "$OUT"
mkdir -p "$OUT/legit" "$OUT/attack" "$OUT/attack-signed" "$OUT/limit"
basename "$HERE" > "$OUT/.example"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
LOG=$OUT/run.log
: > "$LOG"
say() { printf '%s\n' "$*" | tee -a "$LOG"; }

genkey() { # genkey NAME
  openssl genpkey -algorithm ed25519 -out "$TMP/keys/$1.key"
  openssl pkey -in "$TMP/keys/$1.key" -pubout -out "$TMP/keys/$1.pub"
}

ART=liveupdate-standin.bin

# ---------------------------------------------------------------- 1. keys
# Stand-ins for what a real pipeline uses (see ../README.md, "Keys in these examples").
say "== 1. throwaway ed25519 keys"
mkdir "$TMP/keys"
genkey build
genkey ev-signer
genkey other-signer
genkey attacker
genkey policy-owner
cp "$TMP/keys/build.pub" "$TMP/keys/ev-signer.pub" "$TMP/keys/other-signer.pub" "$TMP/keys/policy-owner.pub" "$OUT/"
say "build key       : the vendor's build workflow (what cilock signs build records with)"
say "ev-signer key   : stands in for the stricter (EV) code-signing certificate"
say "other-signer key: stands in for the vendor's other code-signing certificate, also genuine"
say "policy-owner key: signs the policy (the consumer's decision)"
say "attacker key    : used only in the hypothetical variant in step 4b"

# ---------------------------------------------------------------- 2. policy
say "== 2. the policy: an update needs a build record from the build workflow AND a signing record from the pinned signer"
BKID=$("$CILOCK" keyid show "$TMP/keys/build.pub" | awk '{print $1}')
EKID=$("$CILOCK" keyid show "$TMP/keys/ev-signer.pub" | awk '{print $1}')
BB64=$(base64 < "$TMP/keys/build.pub" | tr -d '\n')
EB64=$(base64 < "$TMP/keys/ev-signer.pub" | tr -d '\n')
sed -e "s|__BUILD_KEYID__|$BKID|g" -e "s|__BUILD_PUBKEY_B64__|$BB64|" \
    -e "s|__EVSIGN_KEYID__|$EKID|g" -e "s|__EVSIGN_PUBKEY_B64__|$EB64|" \
    "$HERE/policy.template.json" > "$OUT/policy.json"
"$CILOCK" sign -k "$TMP/keys/policy-owner.key" -f "$OUT/policy.json" -o "$OUT/policy.signed.json" > /dev/null 2>&1
say "policy.json written and signed by the policy-owner key"

# The three steps, each a `cilock run` in a fresh directory so the records hold only what that step saw.
build_step() { # build_step KEY OUTFILE DEST_DIR CMD... : the build step: whatever the command writes to dist/
  local key=$1 att=$2 dest=$3 ci
  shift 3
  ci=$(mktemp -d "$TMP/ci.XXXXXX")
  cp -R "$HERE/src" "$HERE/build.sh" "$HERE/patch.sh" "$ci/"
  ( cd "$ci" && "$CILOCK" run --step build -k "$TMP/keys/$key.key" --workload manual --offline -a command-run \
      -o "$att" -- "$@" ) > "$att.log" 2>&1
  cp "$ci/dist/$ART" "$OUT/$dest/"
}
sign_step() { # sign_step KEY OUTFILE FILE DEST_DIR : the signing step: sign FILE with KEY, attest under the same key
  local key=$1 att=$2 file=$3 dest=$4 ci
  ci=$(mktemp -d "$TMP/ci.XXXXXX")
  cp "$file" "$HERE/sign.sh" "$ci/"
  ( cd "$ci" && "$CILOCK" run --step sign -k "$TMP/keys/$key.key" --workload manual --offline -a command-run \
      -o "$att" -- sh sign.sh "$TMP/keys/$key.key" "$ART" signed "$att.sig" ) > "$att.log" 2>&1
  cp "$ci/signed/$ART" "$OUT/$dest/"; cp "$att.sig" "$OUT/$dest/$ART.sig"
}

# ---------------------------------------------------------------- 3. legit update
say "== 3. legitimate update: built by the build workflow, signed by the pinned signer"
build_step build "$TMP/legit-build.att.json" legit sh build.sh src/source-2018 "dist/$ART"
cp "$TMP/legit-build.att.json" "$OUT/legit/build-attestation.json"
sign_step ev-signer "$TMP/legit-sign.att.json" "$OUT/legit/$ART" legit
cp "$TMP/legit-sign.att.json" "$OUT/legit/attestation.json"
say "update: legit/$ART  (records: legit/build-attestation.json, legit/attestation.json)"

# ---------------------------------------------------------------- 4. attack update
# The real attackers patched an old, genuine updater binary and signed the result with a genuine
# vendor certificate, but not the stricter one. No build ran. The attacker's patching step is
# not recorded here: there was no build, so there is no build record. Only the signing is.
say "== 4. attack update: an old binary patched by hand, signed with the vendor's other (non-EV) signer, never built"
mkdir "$TMP/patched"
sh "$HERE/patch.sh" "$HERE/src/old-2015/liveupdate.txt" "$HERE/src/patch/patch.txt" "$TMP/patched/$ART"
sign_step other-signer "$TMP/attack-sign.att.json" "$TMP/patched/$ART" attack
cp "$TMP/attack-sign.att.json" "$OUT/attack/attestation.json"
say "update: attack/$ART  (signing record: attack/attestation.json; no build record exists)"

# ---------------------------------------------------------------- 4b. hypothetical variant
# NOT what happened. The attacker's best move once a build record is required: write one, signed
# with a key of their own. The build step names one functionary, the build workflow key.
say "== 4b. hypothetical variant: the same patched bytes, with a build record the attacker signs with their own key"
build_step attacker "$TMP/attack-signed-build.att.json" attack-signed sh patch.sh src/old-2015/liveupdate.txt src/patch/patch.txt "dist/$ART"
cp "$TMP/attack-signed-build.att.json" "$OUT/attack-signed/build-attestation.json"
rm "$OUT/attack-signed/$ART"
say "build record: attack-signed/build-attestation.json (attacker key)"

# ---------------------------------------------------------------- 4c. not caught
# NOT blocked, on purpose. This one patches the current source, so its bytes differ from step 4 (same bytes would share evidence). If the attacker holds the build workflow key and the pinned signer's
# key, or sits inside the build, the records are theirs too. See the README, "What the rule does not catch".
say "== 4c. not caught: the attacker holds the build workflow key and the pinned signer key"
build_step build "$TMP/limit-build.att.json" limit sh patch.sh src/source-2018/liveupdate.txt src/patch/patch.txt "dist/$ART"
cp "$TMP/limit-build.att.json" "$OUT/limit/build-attestation.json"
sign_step ev-signer "$TMP/limit-sign.att.json" "$OUT/limit/$ART" limit
cp "$TMP/limit-sign.att.json" "$OUT/limit/attestation.json"
say "update: limit/$ART  (records: limit/build-attestation.json, limit/attestation.json)"

# ---------------------------------------------------------------- 5. the signature says nothing here
say "== 5. signature check against the vendor's signing keys (the check the real update passed)"
for name in legit attack limit; do
  sigok=no
  for k in ev-signer other-signer; do
    if openssl pkeyutl -verify -pubin -inkey "$TMP/keys/$k.pub" -rawin -in "$OUT/$name/$ART" -sigfile "$OUT/$name/$ART.sig" > /dev/null 2>&1; then sigok=yes; fi
  done
  [ "$sigok" = yes ] && say "signature on $name/$ART: valid under a vendor key" || say "signature on $name/$ART: INVALID"
done
rm -f "$OUT"/*/"$ART.sig"

# ---------------------------------------------------------------- 6. verify
# One evidence store is offered for every update: every record above. The consumer asks the same
# question of each update: is there a build record from the build workflow AND a signing record
# from the pinned signer for THIS file?
STORE=()
for f in legit/build-attestation.json legit/attestation.json attack/attestation.json \
         limit/build-attestation.json limit/attestation.json; do
  STORE+=(-a "$OUT/$f")
done
verify() { # verify NAME ARTIFACT_DIR [EXTRA_ATTESTATION]
  local name=$1 rc=0 extra=()
  [ -n "${3:-}" ] && extra=(-a "$OUT/$3")
  "$CILOCK" verify "$OUT/$2/$ART" -p "$OUT/policy.signed.json" -k "$TMP/keys/policy-owner.pub" \
    "${STORE[@]}" ${extra[@]+"${extra[@]}"} --offline > "$OUT/$name/verify.stdout" 2> "$OUT/$name/verify.stderr" || rc=$?
  echo "$rc" > "$OUT/$name/verify.rc"
  say "verify $name: exit code $rc"
  # The verdict lines only; the full stderr is in $OUT/$name/verify.stderr.
  grep -E "^(verified:|denied:|  step |    - )" "$OUT/$name/verify.stderr" \
    | sed -e "s/KeyID [0-9a-f]\{64\}/KeyID <keyid>/" -e "s/verifier with ID [0-9a-f]\{64\}/verifier with ID <keyid>/" -e "s/^/    /" \
    | tee -a "$LOG" || true
}
say "== 6. cilock verify against the policy (same evidence store for every update)"
verify legit legit
verify attack attack
say "-- hypothetical variant 4b (the same store, plus the attacker-signed build record)"
verify attack-signed attack attack-signed/build-attestation.json
say "-- not caught (step 4c)"
verify limit limit

# ---------------------------------------------------------------- 7. what the gate protects
say "== 7. update gate: install only what verified"
for name in legit attack limit; do
  if [ "$(cat "$OUT/$name/verify.rc")" = 0 ]; then
    say "update: $name/$ART installed"
    if grep -q 'INERT MARKER' "$OUT/$name/$ART"; then say "patch in what installed from $name: PRESENT"; else say "patch in what installed from $name: absent"; fi
  else
    say "update: $name/$ART BLOCKED, not installed"
  fi
done
say "-- control: the attack update installed with no gate"
if grep -q 'INERT MARKER' "$OUT/attack/$ART"; then say "patch in ungated update: PRESENT ($(grep 'INERT MARKER' "$OUT/attack/$ART"))"; fi

# ---------------------------------------------------------------- 8. exit
bad=0
[ "$(cat "$OUT/legit/verify.rc")" = 0 ] || bad=1
[ "$(cat "$OUT/attack/verify.rc")" != 0 ] || bad=1
[ "$(cat "$OUT/attack-signed/verify.rc")" != 0 ] || bad=1
if [ "$bad" = 0 ]; then say "RESULT: genuine update passed, patched update blocked (the stolen-keys case of step 4c is not caught)"; else say "RESULT: UNEXPECTED, see $OUT"; exit 1; fi
