#!/bin/sh
# Re-record one fixture: run `dagger check --progress report` in the current
# workspace with its OTLP exporter pointed at rawrecv.py, which stores every
# /v1/traces request body byte for byte. Used on 2026-10-28 with Dagger
# v1.0.0-beta.19 on github.com/testifysec/dagger-pushgate-demo:
#   cold      testdata/suite-seconds changed (2), so the tests execute
#   warm      the same content again (go test check served from cache)
#   fail      compareIdent's `case an`/`case bn` returns swapped in semver/semver.go
#   testsoff  dagger.toml gains [modules.go.settings] test = ["!**"]
#   zero      a copy of the workspace outside any git repository
# usage: record.sh <scenario>   (from the workspace; DAGGER=path to the CLI)
set -u
here=$(cd "$(dirname "$0")" && pwd)
out=$here/$1; mkdir -p "$out"
: > "$out/traces.otlp"
python3 -I "$here/rawrecv.py" "$out/traces.otlp" 4329 & rp=$!
trap 'kill $rp' EXIT
until nc -z 127.0.0.1 4329 2>/dev/null; do :; done
DO_NOT_TRACK=1 XDG_CONFIG_HOME=$(mktemp -d) \
  OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4329 OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf \
  "${DAGGER:-dagger}" check --progress report > /dev/null 2> "$out/report.raw"
echo $? > "$out/exit"
sed 's/\x1b\[[0-9;]*m//g' "$out/report.raw" > "$out/report.txt" && rm "$out/report.raw"
gzip -9f "$out/traces.otlp"
