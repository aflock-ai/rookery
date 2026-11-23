---
title: Trivy
description: "Scan containers, IaC, secrets, and licenses with Trivy under cilock — the SARIF report becomes a signed v0.3 attestation parsed by the rookery sarif attestor."
sidebar_position: 1
examples_repo: tool-trivy-sarif
---

Trivy is Aqua Security's all-in-one scanner — containers, filesystems, IaC, secrets, licenses, and OS/library vulnerabilities, all from one binary. CI/lock wraps the same `trivy` invocation, signs its SARIF output, and links it to the git commit and host environment it ran against.

## Validated invocation

Cilock invokes `trivy` **directly** as the wrapped command — no `bash -c "cp ..."` shim. The real tool is what cilock executes and records (and, with `--trace`, traces).

```bash
cilock run --step trivy-scan \
  --signer-file-key-path _validation/key.pem \
  --outfile attestation.json \
  --attestations sarif,environment,git \
  --enable-archivista=false \
  -- trivy fs --scanners vuln --format sarif --output trivy.sarif .
```

This is the exact line validated end-to-end in [`tool-trivy-sarif`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/tool-trivy-sarif) — don't paraphrase it.

Trivy exits 0 even when it finds vulnerabilities unless you pass `--exit-code <n>` (optionally with `--severity`). The validated example uses the default, so the exit code recorded in `command-run/v0.2` says the scan ran, not whether it found anything; read the findings from `sarif/v0.1`. If you add `--exit-code 1`, also pass cilock's `--ignore-command-exit-code` so CI reads the policy verdict instead of Trivy's exit status.

## What gets captured

A single run with `--attestations sarif,environment,git` produces these predicate types in the signed envelope:

- `https://aflock.ai/attestations/command-run/v0.2` — the actual `argv` and exit code of `trivy`, plus its traced syscalls when you pass `--trace`.
- `https://aflock.ai/attestations/material/v0.3` — Merkle hashes of every input file Trivy read.
- `https://aflock.ai/attestations/product/v0.3` — Merkle hash of `trivy.sarif` as written by the run.
- `https://aflock.ai/attestations/sarif/v0.1` — structured parse of the SARIF report, ready for policy.
- `https://aflock.ai/attestations/environment/v0.1` — host OS, hostname, username, env vars (with redaction).
- `https://aflock.ai/attestations/git/v0.1` — repo commit, branch, dirty/clean state.

## Why this shape

| Pattern | What cilock sees | Verdict |
|---|---|---|
| `-- trivy fs --scanners vuln --format sarif --output trivy.sarif .` | Real `trivy` argv, real exit code, real syscalls (with `--trace`). SARIF written into the workdir is picked up by `product/v0.3` and parsed by `sarif/v0.1`. | **Use this.** |
| `-- bash -c "trivy fs ... && cp trivy.sarif out/"` | `bash` argv, `bash` exit code, `bash` + `cp` syscalls. Trivy's real exit code is hidden behind the shell. | Antipattern. |

The direct invocation matters because the `command-run` attestor records what cilock actually executes. Wrapping the scanner in `bash -c` means a vuln-induced non-zero exit gets either silently swallowed or attributed to `bash`, and the syscall trace (with `--trace`) is the shell's, not Trivy's.

## Validate it locally

```bash
# 1. Generate an ephemeral signing key.
mkdir -p _validation
openssl genpkey -algorithm ed25519 -out _validation/key.pem

# 2. Clone the validated example and run it.
git clone https://github.com/aflock-ai/attestor-compliance-examples.git
cd attestor-compliance-examples/tool-trivy-sarif
cilock run --step trivy-scan \
  --signer-file-key-path ../_validation/key.pem \
  --outfile attestation.json \
  --attestations sarif,environment,git \
  --enable-archivista=false \
  -- trivy fs --scanners vuln --format sarif --output trivy.sarif .

# 3. Confirm the expected predicate types are present.
jq -r '.payload' attestation.json | base64 -d \
  | jq '.predicate.attestations | map(.type)'
```

Expected output (order may vary):

```
https://aflock.ai/attestations/command-run/v0.2
https://aflock.ai/attestations/environment/v0.1
https://aflock.ai/attestations/material/v0.3
https://aflock.ai/attestations/product/v0.3
https://aflock.ai/attestations/sarif/v0.1
https://aflock.ai/attestations/git/v0.1
```

## FAQ

### Does cilock support Trivy?

Yes, two ways. The native `trivy` attestor (`-a trivy`, predicate `https://aflock.ai/attestations/trivy/v0.1`) parses Trivy's `--format json` report into per-class counts, severity rollups and the failed findings. This page shows the other path, the generic [`sarif` attestor](../attestors/sarif): run Trivy with `--format sarif` and cilock captures the report as a signed `sarif/v0.1` attestation, the same uniform predicate it produces for every SARIF-emitting scanner (Grype, Semgrep, gosec, …).

### What does Trivy scan when called from cilock?

CI/lock doesn't change what Trivy scans — Trivy still scans whatever target you pass it (filesystem, container image, repository, Kubernetes cluster, IaC tree). The validated invocation runs `trivy fs --scanners vuln .`, which scans the working directory for OS-package and language-library vulnerabilities. Swap in `trivy image <ref>` or add `--scanners vuln,secret,misconfig,license` to widen coverage; cilock wraps whichever invocation you choose.

### Will the SARIF be empty if Trivy finds nothing?

Yes — and that's fine. Trivy still writes a valid SARIF document with an empty `results` array, the `product/v0.3` attestor still records the file's content hash, and the `sarif/v0.1` predicate is still produced. The collection shape doesn't depend on findings being non-empty, so a clean scan still proves the scan ran against the signed inputs.

## See also

- [`sarif` attestor](../attestors/sarif) — the ingestion path used by this page
- [`tool-trivy-sarif` example](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/tool-trivy-sarif) — the validated end-to-end run
- [Trivy homepage](https://trivy.dev/) — upstream tool documentation
- [Tools index](./index)
