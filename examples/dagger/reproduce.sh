#!/usr/bin/env bash
# Reproduce the dagger attestor example: run a REAL `dagger check` under cilock
# and capture the REAL signed attestation.
#
# dagger is a LIVE RECEIVER: Attest() opens an OTLP/HTTP receiver on 127.0.0.1
# before the wrapped command and points OTEL_EXPORTER_OTLP_* at it; Finalize
# builds the record from the trace the Dagger CLI sent. There is no artifact
# file for the hermetic replay harness to feed it. The plugin's own tests
# replay recorded trace exports through that receiver
# (plugins/attestors/dagger/testdata); this script is the end-to-end proof.
#
# The committed attestation.json is the signed (throwaway ed25519 key)
# collection from one run of this script on 2026-10-29: Dagger v1.0.0-beta.19,
# testifysec/dagger-pushgate-demo at 6e6cbce plus a timestamp comment in
# semver/semver.go, so the Go tests execute. Durations, span counts and
# git/environment fields vary run to run; check names, pass/fail and the
# seven passing tests do not.
#
# Requires: the Dagger CLI v1.0.0-beta.19 and a container runtime its engine
# can start in (or _EXPERIMENTAL_DAGGER_RUNNER_HOST naming a running engine),
# git, openssl, Go to build cilock from this tree.
#
# Usage:
#   ./reproduce.sh                        # builds cilock from the tree
#   CILOCK_BIN=/path/to/cilock DAGGER=/path/to/dagger ./reproduce.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
CILOCK_BIN="${CILOCK_BIN:-/tmp/cilock-dagger-example}"
DAGGER="${DAGGER:-dagger}"
DEMO_COMMIT=6e6cbce2bfd7694913477b3edc673d7f40baeb7b

if [ ! -x "$CILOCK_BIN" ]; then
  echo ">> building cilock from $REPO_ROOT"
  (cd "$REPO_ROOT/cilock" && go build -trimpath -gcflags=all=-dwarf=false -o "$CILOCK_BIN" ./cmd/cilock)
fi
"$DAGGER" version

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git clone -q https://github.com/testifysec/dagger-pushgate-demo "$WORK/demo"
git -C "$WORK/demo" checkout -q "$DEMO_COMMIT"
# A comment no earlier run saw, so the source content (and the input key) is
# new and the engine executes the tests instead of serving them from cache.
printf '\n// reproduce.sh %s\n' "$(date +%s)" >> "$WORK/demo/semver/semver.go"
openssl genpkey -algorithm ed25519 -out "$WORK/key.pem"

# Keep the trace on this machine: no Dagger Cloud.
export DO_NOT_TRACK=1 XDG_CONFIG_HOME="$WORK/xdg"
mkdir -p "$XDG_CONFIG_HOME"
mkdir -p "$WORK/bin" && ln -s "$(command -v "$DAGGER")" "$WORK/bin/dagger"
export PATH="$WORK/bin:$PATH"

cd "$WORK/demo"
"$CILOCK_BIN" run --step dagger-check -a environment,git,dagger \
  --signer-file-key-path "$WORK/key.pem" --offline \
  --outfile "$WORK/attestation.json" -- dagger check

# cilock never overwrites evidence, so it writes into the scratch dir first.
cp "$WORK/attestation.json" "$HERE/attestation.json"
echo ">> wrote $HERE/attestation.json"
