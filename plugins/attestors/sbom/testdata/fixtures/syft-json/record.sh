#!/usr/bin/env bash
# Re-record this fixture from a REAL syft run under cilock (see ../cyclonedx/record.sh).
#   CILOCK=/path/to/cilock-all ./record.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CILOCK="${CILOCK:-cilock}"
WORK="$HERE/.record-work"; rm -rf "$WORK"; mkdir -p "$WORK"; trap 'rm -rf "$WORK"' EXIT
cp -R "$HERE/recording-input/." "$WORK/"
( cd "$WORK"
  openssl genpkey -algorithm ed25519 -out key.pem 2>/dev/null
  "$CILOCK" run --step sbom-scan --workload manual --signer-file-key-path key.pem \
    --outfile attestation.json --attestations sbom --enable-archivista=false \
    -- syft scan dir:. --source-name demo-app --source-version 1.0.0 -o syft-json=bom.syft.json )
cp "$WORK/bom.syft.json"    "$HERE/bom.syft.json"
cp "$WORK/attestation.json" "$HERE/attestation.json"
echo "re-recorded. Update fixture.yaml recording: version/binary_sha256 for $(command -v syft)"
