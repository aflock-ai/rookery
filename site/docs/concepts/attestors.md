---
title: Attestors
sidebar_position: 2
---

# Attestors

An **attestor** is a plugin that asserts facts about a system and stores those facts in a versioned schema. Each attestor has a `Name`, `Type` (a versioned URL identifier like `https://aflock.ai/attestations/git/v0.1`), and a `RunType` that determines which lifecycle phase it runs in.

The versioned `Type` is what lets policy verification target a specific attestor's schema reliably.

## Attestor lifecycle

When CI/lock wraps a step, attestors run in a fixed five-phase lifecycle:

| Phase | What runs here |
|---|---|
| **Pre-material** | Environment-collection attestors that run before any other attestors (e.g. CI metadata, JWT identity, cloud IID). |
| **Material** | Attestors that capture state that may change after the command runs, primarily file digests of inputs. |
| **Execute** | Attestors that record information about the command or process being run. |
| **Product** | Attestors that record what changed during execute, typically file digests of outputs. |
| **Post-product** | Attestors that record additional information about specific products, such as OCI image data or SBOM contents from a saved image tarball. |

This ordering is what makes evidence cohesive: materials are captured before the build runs, products after, and the link between them is the verifiable record of what the step actually produced.

## Attestors in the `cilock` binary

The `cilock` binary registers **30+ attestors** by default. The exact set depends on the binary version; run `cilock attestors list` to see what's compiled into yours, or browse the [attestor catalog](../reference/attestor-catalog.md) for predicate types and lifecycle phases. They cover four broad categories — every attestor name below links to its dedicated reference page:

- **Source & build context:** [`git`](../attestors/git.mdx), [`command-run`](../attestors/command-run.mdx), [`material`](../attestors/material.mdx), [`product`](../attestors/product.mdx), [`environment`](../attestors/environment.mdx), [`configuration`](../attestors/configuration.mdx), [`link`](../attestors/link.mdx), [`lockfiles`](../attestors/lockfiles.mdx)
- **CI platform identity:** [`github-action`](../attestors/github-action.mdx), [`github`](../attestors/github.mdx), [`githubwebhook`](../attestors/githubwebhook.mdx), [`gitlab`](../attestors/gitlab.mdx), [`jenkins`](../attestors/jenkins.mdx), [`jwt`](../attestors/jwt.mdx)
- **Cloud identity & infrastructure:** [`gcp-iit`](../attestors/gcp-iit.mdx), [`docker`](../attestors/docker.mdx), [`oci`](../attestors/oci.mdx), [`k8smanifest`](../attestors/k8smanifest.mdx)
- **Security & compliance evidence:** [`sbom`](../attestors/sbom.mdx), [`sarif`](../attestors/sarif.mdx), [`slsa`](../attestors/slsa.mdx), [`cred-leak`](../attestors/cred-leak.mdx), [`vex`](../attestors/vex.mdx), [`omnitrail`](../attestors/omnitrail.mdx), [`system-packages`](../attestors/system-packages.mdx), [`policyverify`](../attestors/policyverify.mdx), [`maven`](../attestors/maven.mdx)

The `Name()` value (what you pass via `--attestations`) uses hyphens (`command-run`, `github-action`, `aws`) even when the Go package directory uses concatenated form (`commandrun/`, `githubaction/`, `aws-iid/`). The [attestor catalog](../reference/attestor-catalog.md#naming-gotchas) lists the package-vs-Name() mapping.

Per-attestor field schemas, flags, and gotchas are documented on each attestor's individual page (linked above) — those are the source-of-truth pages, generated from the actual Go struct definitions. The [attestor catalog](../reference/attestor-catalog.md) is the comparative overview.

The wider [rookery](../ecosystem/rookery.md) monorepo contains additional attestors that aren't enabled in the default `cilock` binary but can be included via a builder opt-in (see [Build from source](../guides/build-a-custom-cilock.md)): [`sinkhole-flows`](../attestors/sinkhole-flows.md) and [`vsa`](../attestors/vsa.md). The AWS attestors, [`aws`](../attestors/aws.mdx), [`aws-codebuild`](../attestors/aws-codebuild.mdx) and [`aws-config`](../attestors/aws-config.md), are in the `cilock` source but compiled in only with `go build -tags aws_attestors ./cmd/cilock`.

## What to capture

You don't need to enable everything on day one. Most teams adopt evidence in three tiers.

### Foundation

The minimum useful set for any pipeline:

- Git context (`git`)
- CI platform context (`github-action`, `gitlab`, etc.)
- Command execution (`command-run`)
- Material inputs (`material`)
- Product outputs (`product`)

### Recommended next

Once the foundation is stable, add:

- SBOM generation (`sbom`)
- SARIF or security scan results (`sarif`)
- Container or OCI metadata (`oci`, `docker`)
- Timestamping (configured via signer, see [timestamping](./timestamping.md))

### When maturity grows

After evidence is reliably produced and stored:

- Secret scanning (`cred-leak`) for credential exfiltration detection
- Process tracing (`command-run --trace`) for behavioral attack detection
- Policy verification summaries (`policyverify`)
- Release promotion rules (via `cilock verify` policies)
- Cross-system evidence search (via Archivista)
- Compliance report automation

## Attestor security model

Attestations are only as secure as the data that feeds them. Where possible, attestors validate cryptographic material from the environment and include evidence of that validation in the attestation itself for out-of-band verification. The cloud identity attestors (`aws`, `gcp-iit`, `gitlab`) are the canonical examples.

## `cred-leak` attestor {#secretscan-attestor}

The `cred-leak` attestor (registered under the name `secretscan` before; that name and the `--attestor-secretscan-*` flags still work with a deprecation warning and are removed in cilock 6.0) is a `PostProductRunType` attestor that runs [Gitleaks](https://github.com/gitleaks/gitleaks) pattern detection over product files, prior attestations (which include stdout/stderr captured by `command-run`), and the values of sensitive environment variables. Because it runs post-product, it covers everything that finished before it but does not scan concurrent post-product attestors. It is one of the three layers in CI/lock's [defense model](./trust-model.md#the-three-layer-defense).

### Recursive multi-layer decoding

What makes `cred-leak` more than a wrapper around Gitleaks is **recursive decoding**. Many real-world credential stealers hide payloads behind multiple layers of encoding, for example, the LiteLLM PyPI compromise of March 2026 used double-base64. `cred-leak` recursively decodes through base64, hex, and URL-encoded content, running Gitleaks at every depth. The core loop, simplified from `rookery/plugins/attestors/secretscan/scanner.go`:

```go
// Simplified; the real condition also has special cases for double-encoded
// short values and padded base64. See scanner.go for the full version.
if currentDepth < a.maxDecodeLayers {
    for _, scanner := range defaultEncodingScanners { // base64, hex, url
        candidates := scanner.Finder(contentStr)
        for _, candidate := range candidates {
            decodedBytes, err := scanner.Decoder(candidate)
            if err == nil && len(decodedBytes) >= minSensitiveValueLength {
                recursiveFindings, _ := a.scanBytes(
                    decodedBytes, sourceIdentifier, detector,
                    processedInThisScan, currentDepth+1,
                )
                findings = append(findings, recursiveFindings...)
            }
        }
    }
}
```

The three encoding scanners are `base64`, `hex`, and `url`, defined in `encoding.go`. Default `maxDecodeLayers = 3` (`constants.go`); raise via `--attestor-cred-leak-max-decode-layers <n>`. The upstream go-witness implementation is documented in detail at [go-witness/attestation/secretscan](https://github.com/in-toto/go-witness/tree/main/attestation/secretscan); CI/lock's rookery copy started from it and has since diverged: it emits `https://aflock.ai/attestations/cred-leak/v0.2`.

### Fail-closed mode

By default, `cred-leak` records findings as evidence but does not fail the build (`defaultFailOnDetection = false`). Pass `--attestor-cred-leak-fail-on-detection` to make any finding a build-blocker.

### Enabling it

```bash
cilock run --step build \
  --attestations environment,git,github,cred-leak \
  --attestor-cred-leak-fail-on-detection \
  -- make build
```

## Process tracing (`--trace`)

Process tracing is the third layer of CI/lock's defense model. It records the wrapped command's process tree and every file each process opens. On Linux it also records suspicious syscalls (`ptrace`, `memfd_create`, `mount`, `clone`), and the tracer backend is **eBPF where the kernel supports it, falling back to ptrace+seccomp otherwise** (see [How CI/lock captures files](./capture-modes.md) for backend selection). On macOS the backend reads the Seatbelt sandbox report (`sandbox-exec+oslog`). It records the process tree and each exec, but file reads appear only for files inside the working directory, as `file-read-data` events in the process's `syscalls` rather than as `openedFiles`. A report says the sandbox permitted a read, not that it succeeded, and the predicate's `summary.diagnostics.darwin.note` spells out the limits. A policy that matches `openedFiles` matches Linux traces.

### How it works

When `--trace` is set, the `command-run` attestor enables tracing on the wrapped command. The predicate it signs is `https://aflock.ai/attestations/command-run/v0.2`, which interns repeated strings and digests into top-level tables. Each process lists its opened files as `openedFiles`, an array of `{pathId, digestId}` entries that index `paths[]` and `digests[]` (an entry may also carry `dev` and `ino`, together, naming the inode its digest was hashed from), and its syscall records inline:

```go
// v2_marshal.go
type V02Predicate struct {
    Meta      V02Meta          `json:"_meta"`
    Digests   []V02DigestEntry `json:"digests"` // {"digests": {"sha256": "..."}}
    Paths     []string         `json:"paths"`
    Processes []V02Process     `json:"processes"`
    // ...
}

type V02Process struct {
    ProcessID   int            `json:"processid"`
    OpenedFiles []V02FileRef   `json:"openedFiles,omitempty"` // {"pathId": 3, "digestId": 7}
    Syscalls    []SyscallEvent `json:"syscalls,omitempty"`    // "memfd_create", "ptrace", "mount", "clone"
    // ...
}
```

Tracing runs on **Linux and macOS**. On any other platform `--trace` fails the run with `tracing not supported on this platform` (`tracing_unsupported.go`).

### Behavioral OPA policies

The point of recording `openedFiles` is to let Rego policies match credential-harvesting filesystem fingerprints, without needing to see the credential content:

```rego
# policy-trace-behavioral.rego (adapted from 43-trivy-attack-detection)
package cilock.verify

import rego.v1

deny contains msg if {
    some proc in input.processes
    some f in object.get(proc, "openedFiles", [])
    file := input.paths[f.pathId]
    startswith(file, "/tmp/runner_collected")
    msg := sprintf("Suspicious file access: PID %d opened %s, matches credential harvesting pattern",
        [proc.processid, file])
}

deny contains msg if {
    some proc in input.processes
    some f in object.get(proc, "openedFiles", [])
    input.paths[f.pathId] == "/proc/self/environ"
    msg := sprintf("Suspicious file access: PID %d read /proc/self/environ, environment variable harvesting indicator",
        [proc.processid])
}
```

These rules are adapted to the `command-run/v0.2` shape from [`43-trivy-attack-detection/policy-trace-behavioral.rego`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/43-trivy-attack-detection/policy-trace-behavioral.rego), tested in CI against a covert credential-harvesting attack.

### Performance

Trace overhead measured by TestifySec on an `npm install` workload: roughly **36% (5.1s → 6.9s)**. Significant enough that you'd enable trace selectively (e.g. on the build/install steps where third-party code runs), not on every step.

### Enabling it

```bash
cilock run --step build --trace \
  --attestations environment,git,github \
  -- npm install
```

## Custom attestors

When the built-in set doesn't cover what you need, you can write your own. See [Add a custom attestor](../guides/add-a-custom-attestor.md).
