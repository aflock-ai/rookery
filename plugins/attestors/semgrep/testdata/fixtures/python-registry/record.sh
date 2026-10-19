#!/usr/bin/env bash
# Re-record this fixture from a REAL Semgrep run under cilock. The fixture is
# the recorded output of a real run, not a hand-copied sample, so re-record
# when Semgrep or the p/python ruleset changes and commit the diff. Requires:
# semgrep on PATH (OSS CLI; `pip install semgrep==1.119.0` reproduces the
# recorded version), network (the p/python ruleset comes from the Semgrep
# Registry; no account or token), and a cilock built with the semgrep attestor
# (cilock/cmd/cilock links it):
#   CILOCK=/path/to/cilock ./record.sh
#
# --json --output is the documented native spelling (design §7c). --metrics=off
# keeps the run from reporting to Semgrep; it does not change the report.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CILOCK="${CILOCK:-cilock}"
WORK="$HERE/.record-work"; rm -rf "$WORK"; mkdir -p "$WORK"; trap 'rm -rf "$WORK"' EXIT
cp -R "$HERE/recording-input/." "$WORK/"
( cd "$WORK"
  openssl genpkey -algorithm ed25519 -out key.pem 2>/dev/null
  "$CILOCK" run --step semgrep-scan --workload manual --signer-file-key-path key.pem \
    --outfile attestation.json --attestations semgrep --enable-archivista=false \
    -- semgrep --config p/python --metrics=off --json --output semgrep.json vuln.py )
cp "$WORK/semgrep.json" "$HERE/semgrep.json"
cp "$WORK/attestation.json" "$HERE/attestation.json"
echo "re-recorded. Update fixture.yaml recording: provenance to:"
echo "  version:       \"$(semgrep --version 2>/dev/null | head -n1)\""
echo "  binary_sha256: \"$(shasum -a 256 "$(command -v semgrep)" | awk '{print $1}')\""
