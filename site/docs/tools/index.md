---
title: Tools
sidebar_label: Overview
sidebar_position: 0
description: CI/lock signs any CLI tool's output — SBOMs, SARIF, VEX, container metadata, IaC misconfigs. Wrap the tool with `cilock run` and the output becomes a signed v0.3 attestation parsed by the matching rookery attestor — no `cp` shims, no `bash -c` chains.
---

import DocCardList from '@theme/DocCardList';
import {useCurrentSidebarCategory} from '@docusaurus/theme-common';

# Tools

Wrap any CLI security or supply-chain tool with `cilock run` and the tool's structured output becomes a signed v0.3 attestation. The pattern is the same for every tool — CI/lock invokes the tool as its direct child, captures the output file as a real product in the v0.3 Merkle tree, and the matching rookery attestor parses that captured file. No `cp` shims, no `bash -c` shell wrappers.

## The pattern

```bash
cilock run --step <step-name> \
  --signer-file-key-path key.pem \
  --outfile attestation.json \
  --attestations <attestor>,environment,git \
  -- <tool> <args> -o <output-file>
```

What lands in the signed envelope:

| Predicate | Source |
|---|---|
| `command-run/v0.2` | The literal tool argv + exit code; with `--trace`, also the process tree and the files it opened |
| `material/v0.3` | Merkle root over the working tree before the tool runs |
| `product/v0.3` | Merkle root over files the tool produced (the SARIF, the SBOM, the metadata file) |
| Tool-specific | The matching attestor (`sarif`, `sbom`, `vex`, `docker`, `oci`, etc.) parses the captured output and emits its own predicate alongside |

Every tool below is **validated end-to-end** in [aflock-ai/attestor-compliance-examples](https://github.com/aflock-ai/attestor-compliance-examples) — the per-tool examples there are the source of truth for the invocations shown on each tool's page.

## Browse by category

Tools are grouped using the same ontology DevSecOps teams already use, expanded to cover the full lifecycle:

- **SAST** — CodeQL, Semgrep, gosec
- **SCA / Vulnerability** — Trivy, Grype, OSV-Scanner, govulncheck
- **IaC & Configuration** — Checkov, Hadolint
- **Container & Kubernetes** — Kubescape
- **SBOM Generation** — Syft
- **DAST** — OWASP ZAP, Nuclei
- **Cloud Security Posture (CSPM)** — Prowler, Steampipe
- **Compliance & Benchmark** — OpenSCAP, InSpec
- **TLS & Cryptographic Compliance** — testssl.sh
- **Service Mesh & Runtime** — Linkerd, Falco
- **Build & Packaging** — Zarf

The card grid below shows each supported tool with a one-line description, organized in the same order as the sidebar.

<DocCardList items={useCurrentSidebarCategory().items} />

### SAST — Static Application Security Testing

Source-code analysis. Pattern matching, dataflow, type inference; every finding lands as SARIF 2.1.0, parsed by the `sarif` attestor.

- [**CodeQL**](./codeql.mdx) — GitHub's static analysis engine (also powers GitHub Advanced Security). Python, Go, JS/TS, Java, Kotlin, C/C++, C#, Ruby, Swift.
- [**Semgrep**](./semgrep.mdx) — multi-language pattern + dataflow SAST with bundled and custom rulesets.
- [**gosec**](./gosec.mdx) — Go-focused SAST flagging the standard G-codes (weak crypto, insecure RNG, command injection, etc.).

### SCA — Software Composition Analysis

Match installed packages, lockfiles, or container layers against a vulnerability database. The `sarif` attestor captures SARIF 2.1.0 uniformly. Native `trivy` (Trivy JSON) and `govulncheck` attestors also ship in the default binary and keep the match metadata that SARIF flattens.

- [**Trivy**](./trivy.mdx) — containers, IaC, secrets, licenses (multi-target). Also covers SCA via `trivy fs`.
- [**Grype**](./grype.mdx) — image or directory vulnerability matching against the Anchore feed; can consume a pre-built SBOM.
- [**OSV-Scanner**](./osv-scanner.mdx) — lockfile + container scanning against the OpenSSF [OSV.dev](https://osv.dev) database.
- [**govulncheck**](./govulncheck.mdx) — Go-specific scanner with call-graph reachability (flags only the vulns your code actually calls).

### IaC & Configuration

Lint Infrastructure-as-Code and container definitions before they're applied.

- [**Checkov**](./checkov.mdx) — Terraform, CloudFormation, Kubernetes, Helm, ARM, Bicep, Dockerfile, and more.
- [**Hadolint**](./hadolint.mdx) — Dockerfile linter with 100+ rules (pinned base images, package install hygiene, USER root).

### Container & Kubernetes

Image scanning + live-cluster posture against compliance frameworks (NSA/CISA, MITRE ATT&CK, ArmoBest).

- [**Kubescape**](./kubescape.mdx) — Kubernetes posture scanner. Supports static manifests + cluster-snapshot scans.

### SBOM Generation

Software Bill of Materials. The `sbom` attestor parses CycloneDX, SPDX or syft JSON; the emitted predicate type is the SBOM's native URI (`https://cyclonedx.org/bom` or `https://spdx.dev/Document`), or `https://aflock.ai/attestations/sbom/syft-json/v0.1` for syft's own JSON.

- [**Syft**](./syft.mdx) — multi-source SBOM generator (containers, directories, archives, OCI layouts). CycloneDX, SPDX or syft-json output.

### DAST — Dynamic Application Security Testing

Scan a running target. Both tools land SARIF 2.1.0, parsed by the `sarif` attestor.

- [**OWASP ZAP**](./zap.mdx) — spider, passive and active scans driven by the automation framework (`zap.sh -cmd -autorun`).
- [**Nuclei**](./nuclei.mdx) — template-based scanner; `-sarif-export` writes the SARIF file.

### Cloud Security Posture (CSPM)

Query cloud and SaaS APIs for misconfigurations. Each tool has its own attestor, so the predicate keeps fields SARIF would flatten.

- [**Prowler**](./prowler.md) — AWS, GCP, Azure, Kubernetes and Microsoft 365 checks against CIS, NIST, ISO 27001, HIPAA and PCI-DSS (`prowler` attestor).
- [**Steampipe**](./steampipe.md) — SQL over cloud and SaaS APIs; the JSON query result is parsed by the `steampipe` attestor.

### Compliance & Benchmark

Host baselines against published benchmarks.

- [**OpenSCAP**](./oscap.md) — XCCDF profile evaluation from SCAP Security Guide content (`oscap` attestor).
- [**Chef InSpec**](./inspec.md) — CIS, dev-sec.io and custom Ruby profiles (`inspec` attestor).

### TLS & Cryptographic Compliance

- [**testssl.sh**](./testssl.mdx) — protocol, cipher and certificate checks. The JSON report is captured as a product; there is no testssl attestor, and the `sarif` attestor rejects it.

### Service Mesh & Runtime

Capture cluster state and runtime events as signed evidence.

- [**Linkerd**](./linkerd.md) — `linkerd check` and `linkerd viz edges` output, so a policy can deny non-mTLS edges (`linkerd-check` attestor).
- [**Falco**](./falco.md) — runtime-security events from `kubectl logs` (`falco` attestor).

### Build & Packaging

- [**Zarf**](./zarf.mdx) — air-gap package builds (`zarf package create`). Detection-only: no dedicated attestor, the build is captured by the always-on attestors.

## Categorized by output format

| Output format | Tools | Attestor |
|---|---|---|
| **CycloneDX JSON / SPDX JSON / syft-json** | Syft | `sbom` (emits `https://cyclonedx.org/bom`, `https://spdx.dev/Document` or `https://aflock.ai/attestations/sbom/syft-json/v0.1`) |
| **SARIF 2.1.0** | Trivy, Grype, OSV-Scanner, govulncheck, Semgrep, gosec, Checkov, Hadolint, Kubescape, CodeQL, OWASP ZAP, Nuclei | `sarif` |
| **Tool-specific JSON / XML** | Prowler, Steampipe, OpenSCAP, InSpec, Linkerd, Falco | `prowler`, `steampipe`, `oscap`, `inspec`, `linkerd-check`, `falco` |
| **testssl JSON** | testssl.sh | none (captured as a product only) |
| **OpenVEX** | (any VEX-emitting tool — `vexctl`, syft-vex, etc.) | `vex` |
| **BuildKit JSON metadata** | docker buildx | `docker` |
| **`docker save` tarball** | docker save | `oci` |
| **K8s manifest YAML** | `kubectl get` / `kubectl kustomize` | `k8smanifest` |

For the full per-attestor reference (predicate types, schema, JSON example) see the [attestor catalog](../reference/attestor-catalog.md).

## Adding a new tool

The criteria for inclusion:

1. **Stable machine-readable output flag.** Required. The tool must support a documented `--format` / `-o` / `--output-file` flag producing JSON, SARIF, XML, CycloneDX, or SPDX.
2. **Versioned schema.** The output's structure must be stable (a documented schema URL or a clear major-version commitment).
3. **Open source or free tier.** Commercial-only tools without a free tier are documented but not validated against.
4. **Not redundant with an existing attestor.** Avoid double-coverage — if a tool already flows through `sarif` or `sbom` cleanly, it's "supported-via-existing" and gets a tools page, not a new attestor.

See [`CANDIDATE-ATTESTORS.md`](https://github.com/aflock-ai/attestor-compliance-examples/blob/main/CANDIDATE-ATTESTORS.md) for the full evaluation matrix of 35 candidate tools.

## Frequently asked questions

### Does CI/lock support &lt;my tool&gt;?

If the tool emits SARIF 2.1.0, CycloneDX, SPDX, or OpenVEX — yes, today, via the matching attestor. If the tool emits a stable tool-specific JSON schema, file an issue against rookery to add a native attestor.

### Why must the tool be invoked directly by CI/lock?

So `command-run/v0.2` records the tool's real argv, the tracer (with `--trace`) can follow the tool's own process tree, and `product/v0.3` captures the tool's real output file. A `bash -c "cp tool-output.sarif product.sarif"` shim records `bash` in `command-run`, hides the tool from the tracer, and binds an indirect copy as the product — defeating the per-step provenance graph.

### What if the tool exits non-zero on findings?

Most security tools do (gosec, hadolint, trivy with `--exit-code`, checkov, etc.). Use the tool's native "soft-fail" flag (`-no-fail`, `-s`, `--exit-code 0`) so CI/lock's `command-run/v0.2` stays green. Enforce the finding-count gate in your policy's Rego over the captured SARIF, not at the tool exit code.

### What if the tool writes its output to stdout, not a file?

Wrap with a minimal `sh -c '<tool> ... > out.sarif'`. The `command-run` attestor records the full `sh -c` argv including the tool — that's not the `cp` antipattern, it's a single shell redirect routing the tool's output to a file the product attestor can hash. govulncheck, hadolint, and kubectl all need this.

### Can I use the same pattern in CI?

Yes — every tool page shows the raw CI/lock invocation; the [GitHub Actions](../tutorials/github-actions-pipeline.md) and [GitLab CI](../tutorials/gitlab-ci-pipeline.md) tutorials translate it to cilock-action and its GitLab CI template (`cilock.gitlab-ci.yml`). Each scan/build step becomes its own discrete `cilock` run; the release-gate Rego ties them together via `attestationsFrom` + the v0.3 Merkle root binding.

## See also

- [Attestor catalog](../reference/attestor-catalog.md) — every attestor, its predicate type URI, and lifecycle phase
- [The spine of the graph](../concepts/the-spine-of-the-graph.md) — how subject digests link captures across steps
- [Verify a specific file](../guides/verify-a-specific-file.md) — consumer-side inclusion-proof flow
- [`aflock-ai/attestor-compliance-examples`](https://github.com/aflock-ai/attestor-compliance-examples) — every validated tool example, end-to-end

<script type="application/ld+json" dangerouslySetInnerHTML={{__html: JSON.stringify({
  "@context": "https://schema.org",
  "@type": "ItemList",
  "name": "cilock supported tools",
  "description": "CLI security and supply-chain tools whose output can be captured under cilock as a signed v0.3 attestation.",
  "itemListElement": [
    {"@type": "SoftwareApplication", "name": "Syft", "url": "https://cilock.dev/tools/syft", "applicationCategory": "SBOM generator"},
    {"@type": "SoftwareApplication", "name": "Trivy", "url": "https://cilock.dev/tools/trivy", "applicationCategory": "Vulnerability scanner"},
    {"@type": "SoftwareApplication", "name": "Grype", "url": "https://cilock.dev/tools/grype", "applicationCategory": "Vulnerability scanner"},
    {"@type": "SoftwareApplication", "name": "OSV-Scanner", "url": "https://cilock.dev/tools/osv-scanner", "applicationCategory": "Vulnerability scanner"},
    {"@type": "SoftwareApplication", "name": "govulncheck", "url": "https://cilock.dev/tools/govulncheck", "applicationCategory": "Vulnerability scanner"},
    {"@type": "SoftwareApplication", "name": "CodeQL", "url": "https://cilock.dev/tools/codeql", "applicationCategory": "Static analysis"},
    {"@type": "SoftwareApplication", "name": "Semgrep", "url": "https://cilock.dev/tools/semgrep", "applicationCategory": "Static analysis"},
    {"@type": "SoftwareApplication", "name": "gosec", "url": "https://cilock.dev/tools/gosec", "applicationCategory": "Static analysis"},
    {"@type": "SoftwareApplication", "name": "Checkov", "url": "https://cilock.dev/tools/checkov", "applicationCategory": "IaC misconfig scanner"},
    {"@type": "SoftwareApplication", "name": "Hadolint", "url": "https://cilock.dev/tools/hadolint", "applicationCategory": "Dockerfile linter"},
    {"@type": "SoftwareApplication", "name": "Kubescape", "url": "https://cilock.dev/tools/kubescape", "applicationCategory": "Kubernetes posture scanner"},
    {"@type": "SoftwareApplication", "name": "OWASP ZAP", "url": "https://cilock.dev/tools/zap", "applicationCategory": "DAST scanner"},
    {"@type": "SoftwareApplication", "name": "Nuclei", "url": "https://cilock.dev/tools/nuclei", "applicationCategory": "DAST scanner"},
    {"@type": "SoftwareApplication", "name": "Prowler", "url": "https://cilock.dev/tools/prowler", "applicationCategory": "Cloud security posture scanner"},
    {"@type": "SoftwareApplication", "name": "Steampipe", "url": "https://cilock.dev/tools/steampipe", "applicationCategory": "Cloud query engine"},
    {"@type": "SoftwareApplication", "name": "OpenSCAP", "url": "https://cilock.dev/tools/oscap", "applicationCategory": "Compliance scanner"},
    {"@type": "SoftwareApplication", "name": "Chef InSpec", "url": "https://cilock.dev/tools/inspec", "applicationCategory": "Compliance scanner"},
    {"@type": "SoftwareApplication", "name": "testssl.sh", "url": "https://cilock.dev/tools/testssl", "applicationCategory": "TLS scanner"},
    {"@type": "SoftwareApplication", "name": "Linkerd", "url": "https://cilock.dev/tools/linkerd", "applicationCategory": "Service mesh"},
    {"@type": "SoftwareApplication", "name": "Falco", "url": "https://cilock.dev/tools/falco", "applicationCategory": "Runtime security"},
    {"@type": "SoftwareApplication", "name": "Zarf", "url": "https://cilock.dev/tools/zarf", "applicationCategory": "Air-gap packaging"}
  ]
})}} />
