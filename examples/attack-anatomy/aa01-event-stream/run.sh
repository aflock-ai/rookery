#!/usr/bin/env bash
# aa01-event-stream: re-enact the event-stream 3.3.6 release and show a cilock policy blocking it.
# Offline and deterministic. Everything here is inert: two stand-in packages, one marker file.
#
#   ./run.sh                 writes the evidence to ./out
#   OUT=expected ./run.sh    refreshes the committed expected/ directory
#
# Needs: cilock, openssl, GNU tar, gzip, sed, base64. Keys are throwaway and live in a temp dir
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
mkdir -p "$OUT/legit" "$OUT/attack" "$OUT/attack-self-reviewed"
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

# ---------------------------------------------------------------- 1. keys
# Stand-ins for what a real pipeline uses (see ../README.md, "Keys in these examples").
say "== 1. throwaway ed25519 keys"
mkdir "$TMP/keys"
genkey maintainer
genkey reviewer
genkey policy-owner
cp "$TMP/keys/maintainer.pub" "$TMP/keys/reviewer.pub" "$TMP/keys/policy-owner.pub" "$OUT/"
say "maintainer key  : the publish credential (handed to the new maintainer in step 4)"
say "reviewer key    : the second person, who is not the publisher"
say "policy-owner key: signs the policy (the consumer's decision)"

# ---------------------------------------------------------------- 2. policy
say "== 2. the policy: a release needs the publisher's provenance AND a second reviewer's signed review"
MKID=$("$CILOCK" keyid show "$TMP/keys/maintainer.pub" | awk '{print $1}')
RKID=$("$CILOCK" keyid show "$TMP/keys/reviewer.pub" | awk '{print $1}')
MB64=$(base64 < "$TMP/keys/maintainer.pub" | tr -d '\n')
RB64=$(base64 < "$TMP/keys/reviewer.pub" | tr -d '\n')
sed -e "s|__MAINTAINER_KEYID__|$MKID|g" -e "s|__MAINTAINER_PUBKEY_B64__|$MB64|" \
    -e "s|__REVIEWER_KEYID__|$RKID|g" -e "s|__REVIEWER_PUBKEY_B64__|$RB64|" \
    "$HERE/policy.template.json" > "$OUT/policy.json"
"$CILOCK" sign -k "$TMP/keys/policy-owner.key" -f "$OUT/policy.json" -o "$OUT/policy.signed.json" > /dev/null 2>&1
say "policy.json written and signed by the policy-owner key"

publish() { # publish SRC_DIR TGZ_NAME KEYNAME OUTFILE DEST_DIR : pack under cilock, as the publish step
  local src=$1 tgz=$2 key=$3 att=$4 dest=$5 ci
  ci=$(mktemp -d "$TMP/ci.XXXXXX")
  cp -R "$HERE/src" "$HERE/pack.sh" "$ci/"
  ( cd "$ci" && "$CILOCK" run --step publish -k "$TMP/keys/$key.key" --workload manual --offline -a command-run \
      -o "$att" -- sh pack.sh "src/$src" "dist/$tgz" ) > "$att.log" 2>&1
  cp "$ci/dist/$tgz" "$OUT/$dest/"
}
review() { # review TGZ KEYNAME OUTFILE : the reviewer opens the exact tarball and signs the review step
  local tgz=$1 key=$2 att=$3 rv
  rv=$(mktemp -d "$TMP/review.XXXXXX")
  cp "$tgz" "$HERE/review.sh" "$rv/"
  ( cd "$rv" && "$CILOCK" run --step review -k "$TMP/keys/$key.key" --workload manual --offline -a command-run \
      -o "$att" -- sh review.sh "$(basename "$tgz")" ) > "$att.log" 2>&1
}

# ---------------------------------------------------------------- 3. legit release
say "== 3. legitimate release: event-stream-standin 3.3.5, published by the maintainer, reviewed by a second person"
publish legit event-stream-standin-3.3.5.tgz maintainer "$TMP/legit-publish.att.json" legit
cp "$TMP/legit-publish.att.json" "$OUT/legit/attestation.json"
review "$OUT/legit/event-stream-standin-3.3.5.tgz" reviewer "$TMP/legit-review.att.json"
cp "$TMP/legit-review.att.json" "$OUT/legit/review-attestation.json"
say "published release: legit/event-stream-standin-3.3.5.tgz  (attestations: legit/attestation.json, legit/review-attestation.json)"

# ---------------------------------------------------------------- 4. attack release
# The real 3.3.6 was published by a new maintainer who had been given publish rights. The owner's
# identity passes every check, so the new maintainer's publish is attested with the publish key.
# What is missing is anyone else looking at it.
say "== 4. attack release: event-stream-standin 3.3.6, published by the new maintainer, adds a dependency, reviewed by nobody"
publish attack event-stream-standin-3.3.6.tgz maintainer "$TMP/attack-publish.att.json" attack
cp "$TMP/attack-publish.att.json" "$OUT/attack/attestation.json"
say "published release: attack/event-stream-standin-3.3.6.tgz  (publish attestation exists; no review attestation exists)"

# ---------------------------------------------------------------- 4b. hypothetical variant
# NOT what happened. The new maintainer's best move once a second reviewer is required: review
# their own release. The review step names one functionary, the reviewer key, so this must fail.
say "== 4b. hypothetical variant: the new maintainer reviews their own release, signing with the publish key"
review "$OUT/attack/event-stream-standin-3.3.6.tgz" maintainer "$TMP/attack-self-review.att.json"
cp "$TMP/attack-self-review.att.json" "$OUT/attack-self-reviewed/attestation.json"
say "self-review attestation: attack-self-reviewed/attestation.json"

# ---------------------------------------------------------------- 5. verify
# One evidence store is offered for every release: every attestation above, legit and attack.
# The consumer asks the same question of each tarball: published with provenance AND reviewed by a second person?
verify() { # verify NAME TGZ ATTESTATION...
  local name=$1 tgz=$2 rc=0 a args=()
  shift 2
  for a in "$@"; do args+=(-a "$a"); done
  "$CILOCK" verify "$tgz" -p "$OUT/policy.signed.json" -k "$TMP/keys/policy-owner.pub" \
    "${args[@]}" --offline > "$OUT/$name/verify.stdout" 2> "$OUT/$name/verify.stderr" || rc=$?
  echo "$rc" > "$OUT/$name/verify.rc"
  say "verify $name: exit code $rc"
  # The verdict lines only; the full stderr is in $OUT/$name/verify.stderr.
  grep -E "^(verified:|denied:|  step |    - )" "$OUT/$name/verify.stderr" | sed -e "s/KeyID [0-9a-f]\{64\}/KeyID <keyid>/" -e "s/verifier with ID [0-9a-f]\{64\}/verifier with ID <keyid>/" -e "s/^/    /" | tee -a "$LOG" || true
}
STORE=("$OUT/legit/review-attestation.json" "$OUT/legit/attestation.json" "$OUT/attack/attestation.json")
say "== 5. cilock verify against the policy (same evidence store for every release)"
verify legit  "$OUT/legit/event-stream-standin-3.3.5.tgz" "${STORE[@]}"
verify attack "$OUT/attack/event-stream-standin-3.3.6.tgz" "${STORE[@]}"
say "-- hypothetical variant 4b (store also holds the self-review)"
verify attack-self-reviewed "$OUT/attack/event-stream-standin-3.3.6.tgz" "${STORE[@]}" "$OUT/attack-self-reviewed/attestation.json"

# ---------------------------------------------------------------- 6. what the gate protects
# Build the app only from what verified. The marker file is the inert stand-in for the payload.
say "== 6. build gate: use only what verified"
for name in legit attack; do
  tgz=$(ls "$OUT/$name"/*.tgz)
  if [ "$(cat "$OUT/$name/verify.rc")" = 0 ]; then
    sh "$HERE/install.sh" "$tgz" "$TMP/installed-$name" | tee -a "$LOG"
  else
    say "install: $(basename "$tgz") BLOCKED, not unpacked"
  fi
  if [ -e "$TMP/installed-$name/MARKER.txt" ]; then say "marker file after $name: PRESENT"; else say "marker file after $name: absent"; fi
done
say "-- control: the same attack release installed with no gate"
sh "$HERE/install.sh" "$OUT/attack/event-stream-standin-3.3.6.tgz" "$TMP/ungated" | tee -a "$LOG"
if [ -e "$TMP/ungated/MARKER.txt" ]; then say "marker file after ungated install: PRESENT ($(cat "$TMP/ungated/MARKER.txt"))"; fi

# ---------------------------------------------------------------- 7. exit
bad=0
[ "$(cat "$OUT/legit/verify.rc")" = 0 ] || bad=1
[ "$(cat "$OUT/attack/verify.rc")" != 0 ] || bad=1
[ "$(cat "$OUT/attack-self-reviewed/verify.rc")" != 0 ] || bad=1
if [ "$bad" = 0 ]; then say "RESULT: reviewed release passed, unreviewed release blocked"; else say "RESULT: UNEXPECTED, see $OUT"; exit 1; fi
