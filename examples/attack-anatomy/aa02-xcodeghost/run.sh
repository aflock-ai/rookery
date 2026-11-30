#!/usr/bin/env bash
# aa02-xcodeghost: re-enact a swapped Xcode and show a cilock policy blocking it before the build.
# Offline and deterministic. Everything here is inert: two stand-in toolchains, one marker line.
#
#   ./run.sh                 writes the evidence to ./out
#   OUT=expected ./run.sh    refreshes the committed expected/ directory
#
# Needs: cilock, openssl, GNU tar, gzip, sed, base64, sha256sum. Keys are throwaway and live in a
# temp dir that is deleted on exit; they are never written to $OUT.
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
mkdir -p "$OUT/legit" "$OUT/attack" "$OUT/attack-signed"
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
# allowlist NAME TGZ KEY OUTFILE : a signed statement whose subject is the toolchain's sha256
allowlist() {
  local name=$1 tgz=$2 key=$3 out=$4 d
  d=$(sha256sum "$tgz" | cut -d' ' -f1)
  printf '{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"%s","digest":{"sha256":"%s"}}],"predicateType":"urn:attack-anatomy:toolchain-allowlist:v1","predicate":{"note":"toolchain digests this signer vouches for"}}\n' \
    "$name" "$d" > "$TMP/statement.json"
  "$CILOCK" sign -t application/vnd.in-toto+json -k "$TMP/keys/$key.key" -f "$TMP/statement.json" -o "$out" --offline > /dev/null 2>&1
}

# ---------------------------------------------------------------- 1. keys
# Stand-ins for what a real pipeline uses (see ../README.md, "Keys in these examples").
say "== 1. throwaway ed25519 keys"
mkdir "$TMP/keys"
genkey vendor
genkey workstation
genkey mirror
genkey policy-owner
cp "$TMP/keys/vendor.pub" "$TMP/keys/workstation.pub" "$TMP/keys/policy-owner.pub" "$OUT/"
say "vendor key      : signs the allowlist of toolchain digests the vendor ships"
say "workstation key : the developer machine that downloads the toolchain, under cilock"
say "policy-owner key: signs the policy (the consumer's decision)"
say "mirror key      : used only in the hypothetical variant in step 4b"

# ---------------------------------------------------------------- 2. the two toolchains
say "== 2. two stand-in toolchains: the vendor's, and the forum mirror's with two added files"
mkdir -p "$TMP/vendor-site" "$TMP/forum-mirror"
sh "$HERE/pack.sh" "$TMP/vendor-site/xcode-standin-7.0.tgz" "$HERE/src/toolchain"
sh "$HERE/pack.sh" "$TMP/forum-mirror/xcode-standin-7.0.tgz" "$HERE/src/toolchain" "$HERE/src/injected"
for n in vendor-site forum-mirror; do
  say "$n: xcode-standin-7.0.tgz sha256:$(sha256sum "$TMP/$n/xcode-standin-7.0.tgz" | cut -d' ' -f1)"
done
allowlist xcode-standin-7.0.tgz "$TMP/vendor-site/xcode-standin-7.0.tgz" vendor "$OUT/vendor-allowlist.json"
say "vendor-allowlist.json: signed by the vendor key, lists the vendor's toolchain digest only"

# ---------------------------------------------------------------- 3. policy
say "== 3. the policy: the toolchain's digest must be on a vendor-signed allowlist"
VKID=$("$CILOCK" keyid show "$TMP/keys/vendor.pub" | awk '{print $1}')
WKID=$("$CILOCK" keyid show "$TMP/keys/workstation.pub" | awk '{print $1}')
VB64=$(base64 < "$TMP/keys/vendor.pub" | tr -d '\n')
WB64=$(base64 < "$TMP/keys/workstation.pub" | tr -d '\n')
sed -e "s|__VENDOR_KEYID__|$VKID|g" -e "s|__VENDOR_PUBKEY_B64__|$VB64|" \
    -e "s|__WORKSTATION_KEYID__|$WKID|g" -e "s|__WORKSTATION_PUBKEY_B64__|$WB64|" \
    "$HERE/policy.template.json" > "$OUT/policy.json"
"$CILOCK" sign -k "$TMP/keys/policy-owner.key" -f "$OUT/policy.json" -o "$OUT/policy.signed.json" > /dev/null 2>&1
say "policy.json written and signed by the policy-owner key"

fetch() { # fetch FROM_DIR DEST_DIR OUTFILE : the developer machine downloads the toolchain, as the fetch-toolchain step
  local from=$1 dest=$2 att=$3 ci
  ci=$(mktemp -d "$TMP/ci.XXXXXX")
  cp "$HERE/fetch.sh" "$ci/"
  ( cd "$ci" && "$CILOCK" run --step fetch-toolchain -k "$TMP/keys/workstation.key" --workload manual --offline -a command-run \
      -o "$att" -- sh fetch.sh "$from/xcode-standin-7.0.tgz" dist/xcode-standin-7.0.tgz ) > "$att.log" 2>&1
  cp "$ci/dist/xcode-standin-7.0.tgz" "$OUT/$dest/"
}

# ---------------------------------------------------------------- 4. legit download
say "== 4. legitimate: the toolchain downloaded from the vendor, recorded by cilock"
fetch "$TMP/vendor-site" legit "$TMP/legit.att.json"
cp "$TMP/legit.att.json" "$OUT/legit/attestation.json"
say "downloaded: legit/xcode-standin-7.0.tgz  (attestation: legit/attestation.json)"

# ---------------------------------------------------------------- 4a. attack download
# The real tampered Xcode came from a link on developer forums. The developer's download is
# recorded like any other: the record says what was downloaded, not whether it is the vendor's.
say "== 4a. attack: the same file name downloaded from a forum mirror, recorded by cilock"
fetch "$TMP/forum-mirror" attack "$TMP/attack.att.json"
cp "$TMP/attack.att.json" "$OUT/attack/attestation.json"
say "downloaded: attack/xcode-standin-7.0.tgz  (attestation: attack/attestation.json; no vendor statement covers it)"

# ---------------------------------------------------------------- 4b. hypothetical variant
# NOT what happened. The mirror's best move once an allowlist is required: publish its own
# allowlist naming its own file. The policy accepts only the vendor key as the signer of one.
say "== 4b. hypothetical variant: the mirror publishes an allowlist naming its own file, signed with the mirror's key"
allowlist xcode-standin-7.0.tgz "$TMP/forum-mirror/xcode-standin-7.0.tgz" mirror "$OUT/attack-signed/allowlist.json"
say "mirror allowlist: attack-signed/allowlist.json"

# ---------------------------------------------------------------- 5. verify
# One evidence store is offered for every toolchain. The consumer asks the same question of each
# download: is its digest on an allowlist signed by the vendor?
verify() { # verify NAME TGZ ATTESTATION...
  local name=$1 tgz=$2 rc=0 a args=()
  shift 2
  for a in "$@"; do args+=(-a "$a"); done
  "$CILOCK" verify "$tgz" -p "$OUT/policy.signed.json" -k "$TMP/keys/policy-owner.pub" \
    "${args[@]}" --offline > "$OUT/$name/verify.stdout" 2> "$OUT/$name/verify.stderr" || rc=$?
  echo "$rc" > "$OUT/$name/verify.rc"
  say "verify $name: exit code $rc"
  # The verdict lines only; the full stderr is in $OUT/$name/verify.stderr.
  grep -E "^(verified:|denied:|  step |    - )" "$OUT/$name/verify.stderr" \
    | sed -e "s/KeyID [0-9a-f]\{64\}/KeyID <keyid>/" -e "s/verifier with ID [0-9a-f]\{64\}/verifier with ID <keyid>/" -e "s/^/    /" \
    | tee -a "$LOG" || true
}
STORE=("$OUT/vendor-allowlist.json" "$OUT/legit/attestation.json" "$OUT/attack/attestation.json")
say "== 5. cilock verify against the policy (same evidence store for every toolchain)"
verify legit  "$OUT/legit/xcode-standin-7.0.tgz" "${STORE[@]}"
verify attack "$OUT/attack/xcode-standin-7.0.tgz" "${STORE[@]}"
say "-- hypothetical variant 4b (store also holds the mirror's own allowlist)"
verify attack-signed "$OUT/attack/xcode-standin-7.0.tgz" "${STORE[@]}" "$OUT/attack-signed/allowlist.json"

# ---------------------------------------------------------------- 6. what the gate protects
# Build only with a toolchain that verified. The marker line is the inert stand-in for the loader.
say "== 6. build gate: build only with a toolchain that verified"
for name in legit attack; do
  tgz=$OUT/$name/xcode-standin-7.0.tgz
  if [ "$(cat "$OUT/$name/verify.rc")" = 0 ]; then
    sh "$HERE/build.sh" "$tgz" "$TMP/app-$name"
    say "build: app built with the $name toolchain"
  else
    say "build: the $name toolchain BLOCKED, no app built"
  fi
  if [ -e "$TMP/app-$name" ] && grep -q 'INERT MARKER' "$TMP/app-$name"; then say "loader in app after $name: PRESENT"; else say "loader in app after $name: absent"; fi
done
say "-- control: the same toolchain from the forum mirror used with no gate"
sh "$HERE/build.sh" "$OUT/attack/xcode-standin-7.0.tgz" "$TMP/app-ungated"
if grep -q 'INERT MARKER' "$TMP/app-ungated"; then say "loader in app after ungated build: PRESENT ($(grep 'INERT MARKER' "$TMP/app-ungated"))"; fi

# ---------------------------------------------------------------- 7. exit
bad=0
[ "$(cat "$OUT/legit/verify.rc")" = 0 ] || bad=1
[ "$(cat "$OUT/attack/verify.rc")" != 0 ] || bad=1
[ "$(cat "$OUT/attack-signed/verify.rc")" != 0 ] || bad=1
if [ "$bad" = 0 ]; then say "RESULT: vendor toolchain passed, forum-mirror toolchain blocked"; else say "RESULT: UNEXPECTED, see $OUT"; exit 1; fi
