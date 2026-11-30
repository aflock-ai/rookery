#!/usr/bin/env bash
# aa03-ccleaner: re-enact a payload added on the build host and show a cilock policy blocking it.
# Offline and deterministic. Everything here is inert: one stand-in source tree, one comment line.
#
#   ./run.sh                 writes the evidence to ./out
#   OUT=expected ./run.sh    refreshes the committed expected/ directory
#
# Needs: cilock, openssl, git, GNU tar, sed, base64. Keys are throwaway and live in a temp dir
# that is deleted on exit; they are never written to $OUT.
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
mkdir -p "$OUT/legit" "$OUT/attack" "$OUT/limit"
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

ART=ccleaner-standin-5.33.6162.bin

# ---------------------------------------------------------------- 1. keys
# Stand-ins for what a real pipeline uses (see ../README.md, "Keys in these examples").
say "== 1. throwaway ed25519 keys"
mkdir "$TMP/keys"
genkey builder
genkey codesign
genkey policy-owner
cp "$TMP/keys/builder.pub" "$TMP/keys/codesign.pub" "$TMP/keys/policy-owner.pub" "$OUT/"
say "builder key     : the build host's attestation key (what cilock signs build records with)"
say "codesign key    : stands in for the vendor's real code-signing certificate"
say "policy-owner key: signs the policy (the consumer's decision)"

# ---------------------------------------------------------------- 2. the reviewed commit
say "== 2. the reviewed source: one commit, with a fixed author and date so its hash is reproducible"
export GIT_AUTHOR_NAME=reviewer GIT_AUTHOR_EMAIL=reviewer@standin GIT_AUTHOR_DATE='2017-08-01T00:00:00+0000'
export GIT_COMMITTER_NAME=reviewer GIT_COMMITTER_EMAIL=reviewer@standin GIT_COMMITTER_DATE='2017-08-01T00:00:00+0000'
mkdir "$TMP/repo"
cp "$HERE"/src/reviewed/*.c "$TMP/repo/"
git -C "$TMP/repo" init -q
git -C "$TMP/repo" add .
git -C "$TMP/repo" -c commit.gpgsign=false commit -q -m "reviewed source"
TREE=$(git -C "$TMP/repo" rev-parse 'HEAD^{tree}')
say "reviewed tree: $TREE"

# ---------------------------------------------------------------- 3. policy
say "== 3. the policy: a release must come from an attested build whose checkout is the reviewed tree, clean"
BKID=$("$CILOCK" keyid show "$TMP/keys/builder.pub" | awk '{print $1}')
BB64=$(base64 < "$TMP/keys/builder.pub" | tr -d '\n')
sed "s|__REVIEWED_TREE__|$TREE|" "$HERE/rule.rego" > "$OUT/rule.rego"
RULE64=$(base64 < "$OUT/rule.rego" | tr -d '\n')
sed -e "s|__BUILDER_KEYID__|$BKID|g" -e "s|__BUILDER_PUBKEY_B64__|$BB64|" -e "s|__RULE_REGO_B64__|$RULE64|" \
    "$HERE/policy.template.json" > "$OUT/policy.json"
"$CILOCK" sign -k "$TMP/keys/policy-owner.key" -f "$OUT/policy.json" -o "$OUT/policy.signed.json" > /dev/null 2>&1
say "policy.json written and signed by the policy-owner key (rule.rego is the rule it carries)"

# The build host's own scripts live outside the checkout, as they would on a real build machine.
mkdir "$TMP/host"
cp "$HERE"/src/host/*.sh "$HERE/src/implant/crt_hook.c" "$TMP/host/"

build() { # build NAME CC_SCRIPT [implant] : check out the reviewed commit and build it under cilock
  local name=$1 cc=$2 implant=${3:-} co=$TMP/co-$1
  cp -R "$TMP/repo" "$co"
  [ "$implant" = implant ] && sh "$TMP/host/implant.sh" "$co"
  ( cd "$co" && IMPLANT_PAYLOAD="$TMP/host/crt_hook.c" "$CILOCK" run --step build -k "$TMP/keys/builder.key" --workload manual --offline \
      -a command-run,git -o "$TMP/$name.att.json" -- sh "$TMP/host/build.sh" "$TMP/host/$cc" "dist/$ART" "$TMP/keys/codesign.key" ) > "$TMP/$name.run.log" 2>&1
  cp "$co/dist/$ART" "$OUT/$name/"
  # The raw signature is binary that git would diff as text; expected/ keeps it as base64.
  base64 < "$co/dist/$ART.sig" > "$OUT/$name/$ART.sig.b64"
  cp "$TMP/$name.att.json" "$OUT/$name/attestation.json"
}

# ---------------------------------------------------------------- 4. legit build
say "== 4. legitimate build: the reviewed commit, built on the build host under cilock, then signed"
build legit cc-standin.sh
say "built: legit/$ART  (attestation: legit/attestation.json)"

# ---------------------------------------------------------------- 4a. attack build
# The real attackers were already on the build server. Their implant adds a file to the checkout
# before the build, and the build machine signs whatever comes out. The build is still recorded
# by cilock, honestly: the record says what the checkout held.
say "== 4a. attack build: the implant on the build host adds a source file to the checkout, then the host builds and signs"
build attack cc-standin.sh implant
say "built: attack/$ART  (attestation: attack/attestation.json)"

# ---------------------------------------------------------------- 4b. what the rule does not catch
# NOT blocked, on purpose. If the payload goes in at compile time and the checkout stays clean,
# the record shows the reviewed tree and the policy passes. See the README, "What the rule does not catch".
say "== 4b. not caught: a compromised compiler appends the payload at compile time; the checkout stays clean"
build limit cc-implant.sh
say "built: limit/$ART  (attestation: limit/attestation.json)"

# ---------------------------------------------------------------- 5. the signature says nothing here
say "== 5. signature check against the vendor's code-signing key (the check the real installer passed)"
for name in legit attack limit; do
  base64 -d < "$OUT/$name/$ART.sig.b64" > "$TMP/$name.sig"
  if openssl pkeyutl -verify -pubin -inkey "$TMP/keys/codesign.pub" -rawin -in "$OUT/$name/$ART" -sigfile "$TMP/$name.sig" > /dev/null 2>&1; then
    say "signature on $name/$ART: valid"
  else
    say "signature on $name/$ART: INVALID"
  fi
done

# ---------------------------------------------------------------- 6. verify
# One evidence store is offered for every release: all three build records. The consumer asks the
# same question of each release: is it the product of an attested build of the reviewed tree?
verify() { # verify NAME
  local name=$1 rc=0
  "$CILOCK" verify "$OUT/$name/$ART" -p "$OUT/policy.signed.json" -k "$TMP/keys/policy-owner.pub" \
    -a "$OUT/legit/attestation.json" -a "$OUT/attack/attestation.json" -a "$OUT/limit/attestation.json" \
    --offline > "$OUT/$name/verify.stdout" 2> "$OUT/$name/verify.stderr" || rc=$?
  echo "$rc" > "$OUT/$name/verify.rc"
  say "verify $name: exit code $rc"
  # The verdict lines only; the full stderr is in $OUT/$name/verify.stderr.
  grep -E "^(verified:|denied:|  step |    - |      \|  - rego)" "$OUT/$name/verify.stderr" | sed 's/^/    /' | tee -a "$LOG" || true
}
say "== 6. cilock verify against the policy (same evidence store for every release)"
verify legit
verify attack
say "-- not caught (step 4b)"
verify limit

# ---------------------------------------------------------------- 7. what the gate protects
say "== 7. ship gate: ship only what verified"
for name in legit attack limit; do
  if [ "$(cat "$OUT/$name/verify.rc")" = 0 ]; then say "ship: $name/$ART shipped"; else say "ship: $name/$ART BLOCKED, not shipped"; fi
  if [ "$(cat "$OUT/$name/verify.rc")" = 0 ] && grep -q 'INERT MARKER' "$OUT/$name/$ART"; then
    say "implant in what shipped from $name: PRESENT"
  elif [ "$(cat "$OUT/$name/verify.rc")" = 0 ]; then
    say "implant in what shipped from $name: absent"
  fi
done
say "-- control: the attack release shipped with no gate"
if grep -q 'INERT MARKER' "$OUT/attack/$ART"; then say "implant in ungated release: PRESENT ($(grep 'INERT MARKER' "$OUT/attack/$ART"))"; fi

# ---------------------------------------------------------------- 8. exit
bad=0
[ "$(cat "$OUT/legit/verify.rc")" = 0 ] || bad=1
[ "$(cat "$OUT/attack/verify.rc")" != 0 ] || bad=1
if [ "$bad" = 0 ]; then say "RESULT: legit build passed, attack build blocked (the compile-time injection of step 4b is not caught)"; else say "RESULT: UNEXPECTED, see $OUT"; exit 1; fi
