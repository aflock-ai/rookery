---
title: Attestor catalog
sidebar_position: 4
---

# Attestor catalog

Every attestor compiled into the **default `cilock` binary** (verified against the released `cilock`'s `cilock attestors list` output), with its predicate type URL, lifecycle phase, and a one-line summary. Per-attestor JSON schemas live upstream in the witness docs (linked in the table); CI/lock and witness use compatible schemas, with CI/lock attestation types namespaced under `https://aflock.ai/attestations/<name>/<version>` (most are `v0.1`; `command-run` is `v0.2`, `product` and `material` are `v0.3`; `change-approval`, `design-signoff`, `compliance-evidence` and `platform` use the `https://testifysec.com/attestations/` namespace) and witness types under `https://witness.dev/attestations/<name>/v0.1`. CI/lock accepts both via legacy aliases. Several attestors emit upstream-typed predicates (SLSA, OpenVEX, in-toto link, SLSA VSA) instead of an aflock-namespaced one; those exact types are shown in the table.

> Source of truth: [`rookery/cilock/cmd/cilock/main.go`](https://github.com/aflock-ai/rookery/blob/main/cilock/cmd/cilock/main.go) for the registered set; per-attestor source in [`rookery/plugins/attestors/<name>/`](https://github.com/aflock-ai/rookery/tree/main/plugins/attestors).

The current Linux and macOS binary registers **more than 70 attestors**: 3 always run, 3 are on by default, 6 are verify-only decoders (`material-v0.1`, `product-v0.1`, `product-v0.2`, `command-run-v0.1`, `command-run-v0.3`, `cred-leak-v0.1`), and the rest are opt-in. The AWS attestors (`aws`, `aws-codebuild`, `aws-config`) are not in it; they need a build with `-tags aws_attestors`. The Windows binary has no `omnitrail`. The tables below document the most commonly used ones, and every attestor has its own page under [Attestors](../attestors/index.md); run `cilock attestors list` for the authoritative, complete set for your exact binary.

## Inspecting your binary

```bash
# Full table of registered attestors with name, type URL, run type
cilock attestors list

# JSON Schema for a specific attestor's predicate
cilock attestors schema git
```

The `(always run)` and `(default)` markers in `cilock attestors list` show which attestors fire on every `cilock run` and which are enabled without being passed via `--attestations`.

## Source & build context

| Name | Predicate type | Lifecycle | What it captures | Upstream schema |
|---|---|---|---|---|
| `git` (default) | `https://aflock.ai/attestations/git/v0.1` | prematerial | Commit hash, branch, tags, author, committer, dirty status, refs, remotes, parents | [witness/git.md](https://github.com/in-toto/witness/blob/main/docs/attestors/git.md) |
| `command-run` (always run) | `https://aflock.ai/attestations/command-run/v0.2` | execute | argv, exit code, stdout/stderr, and with `--trace` the process tree: per-process `openedFiles` (`{pathId, digestId}` indexes into interned `paths[]`/`digests[]` tables) and syscall records on Linux, execs and working-directory reads on macOS | [witness/command-run.md](https://github.com/in-toto/witness/blob/main/docs/attestors/command-run.md) |
| `material` (always run) | `https://aflock.ai/attestations/material/v0.3` | material | Merkle root over the digests of all files in the working directory before the command runs. Under the default `compact` evidence profile the per-file list is not in the envelope: the predicate carries the root and tree size, and `--material-manifest` keeps the list in a separate file inventory that the predicate references by sha256. `legacy` builds inline the per-file `leaves` (path, fileDigest, leafHash). | [material (v0.3)](../attestors/material.mdx) |
| `product` (always run) | `https://aflock.ai/attestations/product/v0.3` | product | Merkle root over the digests of files changed/created during execute (filtered by `--attestor-product-include-glob` / `--attestor-product-exclude-glob`). Per-file `leaves` are inlined when they fit the compact profile's 128 KiB budget, so every output file is directly verifiable from the signed envelope; a larger set goes to a file inventory the predicate references by sha256 (`inventory`). | [product (v0.3)](../attestors/product.mdx) |
| `inclusion-proof` | `https://aflock.ai/attestations/inclusion-proof/v0.1` | postproduct | Signed RFC 6962 inclusion proof binding a single file's digest to a v0.3 product/material Merkle root. With v0.3 inline leaves, per-file verification flows directly from the product attestation; this attestor handles the standalone envelope path for separately-shipped proofs. | [inclusion-proof](../attestors/inclusion-proof.mdx) |
| `material-v0.1` (legacy, verify-only) | `https://aflock.ai/attestations/material/v0.1` | material | Verify-only decoder for the historical per-file `material` predicate body. `cilock verify` reads pre-cutover envelopes through this registration; not produced. | [material legacy](../attestors/material.mdx) |
| `product-v0.1` (legacy, verify-only) | `https://aflock.ai/attestations/product/v0.1` | product | Verify-only decoder for the historical per-file `product` predicate body. | [product legacy](../attestors/product.mdx) |
| `product-v0.2` (legacy, verify-only) | `https://aflock.ai/attestations/product/v0.2` | product | Verify-only decoder for v0.2 envelopes — same predicate body as v0.1 (the in-toto `Statement.Subject` is what differed). | [product legacy](../attestors/product.mdx) |
| `environment` (default) | `https://aflock.ai/attestations/environment/v0.1` | prematerial | OS, kernel, env vars (sensitive vars obfuscated or filtered) | [witness/environment.md](https://github.com/in-toto/witness/blob/main/docs/attestors/environment.md) |
| `configuration` | `https://aflock.ai/attestations/configuration/v0.2` | prematerial | Captures the CLI flags for the step (v0.2: config-file capture removed, args-only) | (cilock-native) |
| `link` | `https://in-toto.io/attestation/link/v0.3` | postproduct | in-toto link statement format (legacy in-toto compat) | [witness/link.md](https://github.com/in-toto/witness/blob/main/docs/attestors/link.md) |
| `lockfiles` | `https://aflock.ai/attestations/lockfiles/v0.1` | prematerial | Hashes of detected lockfiles for package-manager integrity | [witness/lockfiles.md](https://github.com/in-toto/witness/blob/main/docs/attestors/lockfiles.md) |
| `go-build` | `https://aflock.ai/attestations/go-build/v0.1` | postproduct | Build provenance Go embeds in compiled binaries (`runtime/debug.BuildInfo`: module path, dependency versions, VCS commit, build settings), read from the step's product binaries. | (cilock-native; see [go-build](../attestors/go-build.mdx)) |
| `git-changes` | `https://aflock.ai/attestations/git-changes/v0.1` | prematerial | Changed paths of a commit as a proof a verifier recomputes from the pushed trees. Requested by name; never auto-detected. | (cilock-native; see [git-changes](../attestors/git-changes.md)) |

## CI platform identity

| Name | Predicate type | Lifecycle | What it captures | Upstream schema |
|---|---|---|---|---|
| `github-action` | `https://aflock.ai/attestations/github-action/v0.2` or `/v0.1` | execute | Workflow, job, run-id, actor, event, ref, SHA from `GITHUB_*` env. v0.2 when the body records the resolved `action.yml` digest or composite steps, otherwise v0.1. | (cilock-native) |
| `github` | `https://aflock.ai/attestations/github/v0.1` | prematerial | GitHub OIDC token claims (audience, subject, repo, ref) | [witness/github.md](https://github.com/in-toto/witness/blob/main/docs/attestors/github.md) |
| `github-review` | `https://aflock.ai/attestations/github-review/v0.1` | prematerial | GitHub pull-request review state (reviewers, approval decisions) for the commit, fetched from the GitHub REST API. | (cilock-native; see [github-review](../attestors/github-review.mdx)) |
| `githubwebhook` | `https://aflock.ai/attestations/githubwebhook/v0.1` | postproduct | Inbound webhook payload digest for chain-of-custody | (cilock-native) |
| `gitlab` | `https://aflock.ai/attestations/gitlab/v0.1` | prematerial | GitLab CI JWT identity, pipeline, job, runner, ref | [witness/gitlab.md](https://github.com/in-toto/witness/blob/main/docs/attestors/gitlab.md) |
| `gitlab-review` | `https://aflock.ai/attestations/gitlab-review/v0.1` | prematerial | GitLab merge request review state for the commit, fetched from the GitLab REST API: each approval bound to the exact head sha it approved, approval rules by tier, head pipelines and statuses, unresolved threads. | (cilock-native; see [gitlab-review](../attestors/gitlab-review.mdx)) |
| `jenkins` | `https://aflock.ai/attestations/jenkins/v0.1` | prematerial | Jenkins build identity and job context | [witness/jenkins.md](https://github.com/in-toto/witness/blob/main/docs/attestors/jenkins.md) |
| `jwt` | `https://aflock.ai/attestations/jwt/v0.1` | prematerial | Generic JWT identity capture (used for non-built-in OIDC sources) | [witness/jwt.md](https://github.com/in-toto/witness/blob/main/docs/attestors/jwt.md) |
| `platform` (default) | `https://testifysec.com/attestations/platform/v0.1` | prematerial | The TestifySec platform tenant and product the run is bound to, from a `cilock login` session or an ambient CI workflow identity. Skipped when there is no platform identity. | (cilock-native; see [platform](../attestors/platform.mdx)) |

## Cloud identity & infrastructure

| Name | Predicate type | Lifecycle | What it captures | Upstream schema |
|---|---|---|---|---|
| `aws` | `https://aflock.ai/attestations/aws/v0.1` | prematerial | AWS EC2 instance identity document, cryptographically validated against the AWS public key. Only in a build with `-tags aws_attestors`. | [witness/aws.md](https://github.com/in-toto/witness/blob/main/docs/attestors/aws.md) |
| `aws-codebuild` | `https://aflock.ai/attestations/aws-codebuild/v0.1` | prematerial | AWS CodeBuild project identity and build metadata. Only in a build with `-tags aws_attestors`. | [witness/aws-codebuild.md](https://github.com/in-toto/witness/blob/main/docs/attestors/aws-codebuild.md) |
| `gcp-iit` | `https://aflock.ai/attestations/gcp-iit/v0.1` | prematerial | GCP Instance Identity Token, validated against GCP keys | [witness/gcp-iit.md](https://github.com/in-toto/witness/blob/main/docs/attestors/gcp-iit.md) |
| `docker` | `https://aflock.ai/attestations/docker/v0.1` | postproduct | Docker buildx metadata file digests, image tags | [witness/docker.md](https://github.com/in-toto/witness/blob/main/docs/attestors/docker.md) |
| `oci` | `https://aflock.ai/attestations/oci/v0.1` | postproduct | OCI image content from saved image tarball, layers, config, manifests | [witness/oci.md](https://github.com/in-toto/witness/blob/main/docs/attestors/oci.md) |
| `k8smanifest` | `https://aflock.ai/attestations/k8smanifest/v0.2` | postproduct | Kubernetes manifest digests for deploy artifacts | [witness/k8smanifest.md](https://github.com/in-toto/witness/blob/main/docs/attestors/k8smanifest.md) |

## Security & compliance evidence

| Name | Predicate type | Lifecycle | What it captures | Upstream schema |
|---|---|---|---|---|
| `sbom` | `https://spdx.dev/Document` or `https://cyclonedx.org/bom` | postproduct | Parses CycloneDX or SPDX JSON files in the products and embeds the SBOM document, signed under the format's own type. (`https://aflock.ai/attestations/sbom/v0.1` is registered so `-a` can select the attestor by type; no run signs under it.) | [witness/sbom.md](https://github.com/in-toto/witness/blob/main/docs/attestors/sbom.md) |
| `sarif` | `https://aflock.ai/attestations/sarif/v0.1` | postproduct | Parses SARIF result files (CodeQL, Semgrep, gosec, Trivy, etc.). Outer predicate wraps the SARIF report at `.report`, so Rego policies use `input.report.runs` not `input.runs`. | [witness/sarif.md](https://github.com/in-toto/witness/blob/main/docs/attestors/sarif.md) |
| `slsa` | `https://slsa.dev/provenance/v1` | postproduct | Emits SLSA Provenance v1 from the `cilock` run context. Uses the upstream SLSA predicate type directly. | [witness/slsa.md](https://github.com/in-toto/witness/blob/main/docs/attestors/slsa.md) |
| `slsa-provenance-v1` | `https://slsa.dev/provenance/v1` | verify | Typed SLSA Provenance v1, registered via the attestation factory. Distinct from the postproduct `slsa` attestor (which embeds provenance during a build). | (cilock-native) |
| `govulncheck` | `https://aflock.ai/attestations/govulncheck/v0.1` | postproduct | Parses `govulncheck` JSON — reports both imported and **reachable** Go vulnerabilities (call-graph based), not just dependency presence. | (cilock-native) |
| `test-results` | `https://aflock.ai/attestations/test-results/v0.1` | postproduct | Structured test-run results parsed from JUnit XML or CTRF JSON report files in the products (per-test pass/fail/skip). | (cilock-native) |
| `cred-leak` | `https://aflock.ai/attestations/cred-leak/v0.2` | postproduct | Gitleaks pattern scan with **recursive base64/hex/URL decode** (default `maxDecodeLayers=3`); `--attestor-cred-leak-fail-on-detection` blocks the build on hits. Formerly `secretscan`: old `secretscan/v0.1` envelopes are read by the verify-only `cred-leak-v0.1` decoder, and the `secretscan` name and flag spellings are deprecated aliases removed in cilock 6.0. See [concepts → secretscan](../concepts/attestors.md#secretscan-attestor). | [witness/secretscan.md](https://github.com/in-toto/witness/blob/main/docs/attestors/secretscan.md) |
| `vex` | `https://openvex.dev/ns` | postproduct | Vulnerability Exploit Exchange, explicit vulnerability disposition statements. Uses the upstream OpenVEX predicate type. | [witness/vex.md](https://github.com/in-toto/witness/blob/main/docs/attestors/vex.md) |
| `omnitrail` | `https://aflock.ai/attestations/omnitrail/v0.1` | prematerial | OmniTrail tooling trail (Linux/Darwin only; Windows builds excluded for this reason) | [witness/omnitrail.md](https://github.com/in-toto/witness/blob/main/docs/attestors/omnitrail.md) |
| `system-packages` | `https://aflock.ai/attestations/system-packages/v0.1` | prematerial | OS package inventory (deb/rpm/apk) | [witness/system-packages.md](https://github.com/in-toto/witness/blob/main/docs/attestors/system-packages.md) |
| `policyverify` | `https://slsa.dev/verification_summary/v1` | verify | Records a SLSA Verification Summary Attestation (VSA) for the verify result. **Verify-type attestor:** runs only inside `cilock verify`; cannot be combined with run-type attestors in `cilock run`. | (cilock-native; see [verify-in-a-release-gate](../guides/verify-in-a-release-gate.md)) |
| `maven` | `https://aflock.ai/attestations/maven/v0.1` | prematerial | Maven build context (POM path defaults to `pom.xml`) and dependency declarations | [witness/maven.md](https://github.com/in-toto/witness/blob/main/docs/attestors/maven.md) |

## Human sign-off and change evidence

| Name | Predicate type | Lifecycle | What it captures | Upstream schema |
|---|---|---|---|---|
| `change-approval` | `https://testifysec.com/attestations/change-approval/v0.1` | prematerial | One person's approval of one exact `base..head` change and policy release. Signs only through `--human`. | (cilock-native; see [change-approval](../attestors/change-approval.md)) |
| `design-signoff` | `https://testifysec.com/attestations/design-signoff/v0.1` | prematerial | One person's sign-off on a design document at a commit, with the 21 CFR 11.50 fields. Signs only through `--human`. | (cilock-native; see [design-signoff](../attestors/design-signoff.md)) |
| `fleet-change` | `https://aflock.ai/attestations/fleet-change/v0.1` | postproduct | The record of one root change `jade fleet` made on one host: plan, steps, redacted output. | (cilock-native; see [fleet-change](../attestors/fleet-change.md)) |

## Always-run and default sets

Verified from `rookery/cilock/cli/run.go`, `rookery/cilock/internal/options/run.go` and the live `cilock attestors list`:

- **Always run** (run on every `cilock run`, not controlled by `--attestations`): `material`, `product`, and `command-run` (when a command is wrapped). `--no-default-attestor` can drop `product` or `material`, not both; it cannot drop `command-run`.
- **Default attestation set** (when `--attestations` is not specified): `environment,git,platform` (comma-separated, per cobra `StringSlice` semantics). `platform` binds the attestation to the hosted-platform tenant/product and is dropped from the default set when there is no platform session. An explicit `-a platform` is never dropped and fails the run without a session.

Pass additional attestors with `--attestations "<a>,<b>,<c>"` (comma-separated, not space). CI/lock also accepts the legacy witness URL aliases via `attestation.RegisterLegacyAliases()`, called from `cilock/cmd/cilock/main.go` at startup.

## Naming gotchas

The on-disk Go package name and the attestor's `Name()` aren't always identical. Use the `Name()` value when passing `--attestations`:

| Go package directory | Attestor `Name()` (use this in `--attestations`) |
|---|---|
| `plugins/attestors/commandrun/` | `command-run` |
| `plugins/attestors/githubaction/` | `github-action` |
| `plugins/attestors/aws-iid/` | `aws` |

## Available in rookery but not in the default `cilock` binary

These attestors live in [`rookery/plugins/attestors/`](https://github.com/aflock-ai/rookery/tree/main/plugins/attestors) but are not registered in the default `cilock` binary (some are imported but not registered, others aren't imported at all). To include them, add the blank-import to `cilock/cmd/cilock/main.go` and rebuild — see [Build a custom CI/lock](../guides/build-a-custom-cilock.md):

`sinkhole-flows`, `vsa`

Confirm against your own binary with `cilock attestors list` — the registered set changes between releases, and several attestors (`oscap`, `inspec`, `kube-bench`, `prowler`, `steampipe`, `pip-install`, `asff`, `docker-bench`, `structured-data`) that were previously opt-in are now registered by default.
