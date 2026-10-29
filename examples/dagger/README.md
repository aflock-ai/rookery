# dagger: live reproduction example

`attestation.json` is a real signed collection from `reproduce.sh`, run on
2026-10-29 with Dagger v1.0.0-beta.19 against
[testifysec/dagger-pushgate-demo](https://github.com/testifysec/dagger-pushgate-demo)
at `6e6cbce`. It was signed with a throwaway ed25519 key and `--offline`.

## Why a reproduction and not the hermetic gate

The `dagger` attestor is a live receiver. Its `Attest` opens an OTLP/HTTP
receiver on `127.0.0.1` before the wrapped command and points
`OTEL_EXPORTER_OTLP_*` at it; `Finalize` builds the record from the trace the
Dagger CLI sent. There is no product file for the catalog-coverage harness to
inject, so the attestor is listed in `liveOnly` in
`presets/all/catalogtest/catalog_coverage_test.go`.

The parsing is still tested hermetically: the plugin's tests replay real OTLP
exports captured from Dagger (cold, warm, failing test, tests switched off,
zero checks; `plugins/attestors/dagger/testdata`) through the same receiver.

## What the run shows

The `dagger/v0.1` predicate in `attestation.json`: two checks, both passed and
not cached; the `go/packages/tests/test` check reports its seven tests, all
`pass`. Durations, span counts, the git and environment attestations, and
whether the environment attestor saw the `OTEL_EXPORTER_OTLP_*` variables (it
runs beside the dagger attestor in the same stage) vary from run to run.

## Run it

```bash
./reproduce.sh
# or, with prebuilt binaries:
CILOCK_BIN=/path/to/cilock DAGGER=/path/to/dagger ./reproduce.sh
```
