---
title: Nuclei
description: Run ProjectDiscovery Nuclei under cilock — the SARIF report it emits via -sarif-export becomes a signed v0.3 attestation parsed by the rookery sarif attestor; supports any of Nuclei's ~13,000 community templates.
sidebar_position: 13
examples_repo: tool-nuclei-sarif
---

Nuclei is the fastest-growing template-based scanner — ~13,000 community-maintained YAML templates covering CVEs, default credentials, exposed dashboards, security-header misconfigurations, tech fingerprints, and DAST checks for URLs, IPs, and CIDRs. Cilock doesn't replace Nuclei. It runs the same `nuclei -sarif-export <file>` command you already use and turns the SARIF report into a **signed v0.3 in-toto attestation** that records the exact argv, the working-directory files (vendored templates included), the SARIF file Nuclei produced, and the structured findings — all in one envelope policy can evaluate later.

## Validated invocation

```bash
cilock run --step nuclei-scan \
  --signer-file-key-path key.pem \
  --outfile attestation.json \
  --attestations sarif,environment,git \
  --enable-archivista=false \
  -- nuclei \
       -u https://public-firing-range.appspot.com/ \
       -t http/exposures/ -t http/technologies/ -t http/misconfiguration/ \
       -sarif-export nuclei.sarif \
       -rl 20 -c 25 -no-color -stats -timeout 8 -retries 1
```

`-sarif-export nuclei.sarif` is the required flag — that's the file the `sarif` attestor picks up. The `-t` flags scope the run to a deterministic template subset (the full ~13k library works too but takes longer and changes when templates ship). `-rl 20 -c 25` keeps the scan polite against shared testbeds. Nuclei exits `0` whether or not findings are present, so no soft-fail flag is needed.

Run `nuclei -update-templates` once before the first scan so the template library is on disk and reproducible across runs.

## What gets captured
A successful run emits a DSSE envelope with six predicate entries:

| Predicate | What it records |
|---|---|
| `https://aflock.ai/attestations/environment/v0.1` | OS, arch, env vars (filtered), CI hints |
| `https://aflock.ai/attestations/git/v0.1` | repo state — head SHA, branch, dirty bit |
| `https://aflock.ai/attestations/material/v0.3` | Merkle tree of the files under `--workingdir` before the scan ran (a directory walk; per-file reads are recorded only with `--trace`) |
| `https://aflock.ai/attestations/command-run/v0.2` | the literal nuclei argv + exit code + stdout/stderr digests |
| `https://aflock.ai/attestations/product/v0.3` | Merkle tree of files Nuclei produced (the SARIF report) |
| `https://aflock.ai/attestations/sarif/v0.1` | parsed SARIF — driver name (`Nuclei`), ruleset, structured findings |

The `sarif` predicate is what your verify-time rego gate reads. The `command-run` predicate is what proves the template selection and target weren't tampered with after the fact.

## Why this shape

`cilock run -- nuclei -u <target> -sarif-export <file>` invokes nuclei directly. The antipattern would be wrapping in `bash -c "cp ..."`, which breaks three properties at once:

- `command-run` would record `bash` plus a `-c` string, not the nuclei argv — so consumers couldn't see which templates / rate limits / target the scan ran against.
- With `--trace`, the ptrace spy would trace `cp`, not `nuclei` — so material→product causality is wrong; the spy never observes nuclei reading its templates or writing the SARIF.
- `sarif` would still parse a file `cilock` never observed being produced inside the traced process tree.

With the direct invocation:

- `command-run` records `["nuclei","-u","https://...","-t","http/exposures/",...,"-sarif-export","nuclei.sarif",...]` verbatim.
- `product` captures `nuclei.sarif` as a file written during the wrapped step.
- `sarif` parses that same file — and the digest matches what `product` recorded.

## Validate it locally
```bash
# Confirm all six predicates are present
jq -r '.payload' attestation.json | base64 -d \
  | jq '.predicate.attestations | map(.type)'
```

Expected output:

```json
[
  "https://aflock.ai/attestations/environment/v0.1",
  "https://aflock.ai/attestations/git/v0.1",
  "https://aflock.ai/attestations/material/v0.3",
  "https://aflock.ai/attestations/command-run/v0.2",
  "https://aflock.ai/attestations/product/v0.3",
  "https://aflock.ai/attestations/sarif/v0.1"
]
```

```bash
# Confirm command-run captured the real nuclei argv (not bash -c)
jq -r '.payload' attestation.json | base64 -d \
  | jq '.predicate.attestations[]
        | select(.type=="https://aflock.ai/attestations/command-run/v0.2")
        | .attestation.cmd'
```

Expected output:

```json
[
  "nuclei",
  "-u",
  "https://public-firing-range.appspot.com/",
  "-t",
  "http/exposures/",
  "-t",
  "http/technologies/",
  "-t",
  "http/misconfiguration/",
  "-sarif-export",
  "nuclei.sarif",
  "-rl",
  "20",
  "-c",
  "25",
  "-no-color",
  "-stats",
  "-timeout",
  "8",
  "-retries",
  "1"
]
```

Validated against cilock v0.3 + Nuclei v3.8.0 + 2,521 templates loaded from the `http/exposures/`, `http/technologies/`, and `http/misconfiguration/` trees — produces 14 findings against Google's [Public Firing Range](https://public-firing-range.appspot.com/) in ~4m 27s.

## Notes

- **Template selection.** `-t <path>` selects template directories; `-tags <tag1,tag2>` filters by tag (e.g. `-tags cve,exposure,misconfig`). Scoping to a subset is what makes the run deterministic — the full template library is community-maintained and grows over time, so an unscoped scan can change findings week-over-week without any change in target. For policy work, pin the template subset (or vendor a specific template directory) and record it in the cilock argv.
- **`-update-templates` cadence.** Nuclei caches its template library at `~/nuclei-templates/` and refreshes on `nuclei -update-templates`. Run the update step out-of-band (CI bootstrap, container build, scheduled job) — NOT inside the cilock-wrapped scan — so the template tree does not change mid-scan. Templates under `~/nuclei-templates/` sit outside `--workingdir` and are not in `material`; vendor them into the working directory if you want their digests recorded.
- **Rate-limit etiquette.** Public testbeds (`public-firing-range.appspot.com`, `testphp.vulnweb.com`) tolerate scans because they're built for it, but they're shared infrastructure. Use `-rl 20` (requests/sec global) and `-c 25` (concurrent templates per host) as a polite default. Production targets you own can run at the defaults; targets you don't own should not be scanned at all.
- **Severity flag selection.** Add `-severity critical,high` to scope the run to high-impact templates. The `command-run` predicate records the filter, so the policy gate at verify time sees which severities the scan covered.

## FAQ

**Does cilock support Nuclei?**
Yes. Nuclei emits SARIF natively via `-sarif-export <file>` and the `sarif` attestor parses it; the validated invocation above is captured end-to-end in [`attestor-compliance-examples/tool-nuclei-sarif`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/tool-nuclei-sarif). No new attestor is required.

**Which templates run by default?**
With no `-t` or `-tags` flag, Nuclei runs its entire installed template library (~13,000 community templates from `~/nuclei-templates/`). For attestation purposes that's usually too broad — pin a subset like `-t http/exposures/ -t http/cves/ -t http/misconfiguration/` (or `-tags cve,exposure`) so the `command-run` predicate is reproducible across runs and the scan duration is bounded.

**How is this different from running Nuclei standalone?**
Standalone Nuclei writes a SARIF file to disk. Cilock wraps the same invocation and produces a DSSE-signed envelope containing six predicates: the literal nuclei argv (`command-run`), digests of the working-directory files present before the scan (`material`), the digest of the SARIF file Nuclei wrote (`product`), the parsed SARIF findings (`sarif`), plus environment and git context. Your policy gate at deploy time evaluates the signed envelope, not the unsigned SARIF.

**Can I gate on finding severity in policy?**
Yes. The `sarif` attestor exposes each result's `level` (`error`, `warning`, `note`, `none`) and the underlying SARIF rule's `properties` (which Nuclei populates with `severity`: `critical`/`high`/`medium`/`low`/`info`). A rego gate can count findings by severity and block deploys above a threshold — e.g. fail if any `critical` or `high` finding is present.

**Does cilock pin the template library version?**
Cilock records the exact `nuclei` argv, and `material` holds digests of the working directory before the scan, so a vendored template directory inside it (`-t ./vendored-templates/`) has every template digest recorded. If you reference the system template library (`~/nuclei-templates/`), Nuclei's own update cadence governs reproducibility — pin Nuclei's version and run `-update-templates` deterministically in CI bootstrap.

## See also

- [`sarif` attestor](../attestors/sarif) — the underlying ingestion path
- [Validated example: `tool-nuclei-sarif`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/tool-nuclei-sarif) — captured envelope + SARIF + `reproduce.sh`
- [Nuclei upstream](https://github.com/projectdiscovery/nuclei) — templates, CLI reference
- [How cilock policy works](../guides/policy) — using SARIF findings at the deploy gate
- [Tools index](./index)
