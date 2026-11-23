# Detector catalog

Auto-generated from `plugins/attestors/*/detector.yaml`. Run
`./scripts/gen-detector-catalog.sh` to refresh.

Total: 51 detectors.

| Name | Gates | Trace | Description |
|------|-------|-------|-------------|
| `alps-evidence` | pre | `off` | Observes coding-agent process context (Claude Code, Codex, Cursor, Gemini CLI, ...) in cilock's ancestry at collection time. This is forgeable attribution data, not authenticated identity or policy evidence. |
| `asff` | pre + post | `off` | Captures AWS Security Finding Format (ASFF) reports from AWS Security Hub (typically the output of `aws securityhub get-findings`). |
| `aws` | pre | `off` | Captures the AWS Instance Identity Document when running on EC2 (or any host that can reach the EC2 IMDS endpoint). |
| `aws-codebuild` | pre | `off` | Captures AWS CodeBuild context (project name, build ID, batch build ID, region) when running inside an AWS CodeBuild job. |
| `aws-config` | pre + post | `off` | Captures AWS Config compliance state for resources (output of `aws configservice get-compliance-details-by-config-rule` and related calls). |
| `base-ancestry` | pre | `off` | Records where the tested commit sits relative to its base branch: head, the base commit the clone could see, their merge-base, and whether the head includes that base. A verifier joins it with the provider's current base to enforce 'current with base'. |
| `buildpacks` | pre + post | `full` | Captures Cloud Native Buildpacks build provenance: the built image digest, run image, buildpack group, and the image's own SBOM-layer digest from the lifecycle's own outputs. |
| `change-approval` | pre | `off` | Records a person's approval of one exact change: repository, base and head commit, the digest of the observed changed paths, and the policy release the approval is for. |
| `code-review` | pre | `off` | Records the result of a direct code review: one reviewer session's verdict on one exact diff (base..head) under a reviewer configuration read from the default branch, as the runner (`jade review worker-run`) wrote it. Set CODE_REVIEW_RESULT or --attestor-code-review-result to the result JSON. |
| `command-run` |  | `off` | Runs the wrapped command and records it: the command line, exit code, logs and, with --trace, every process the command ran with the files each opened. A trace over a size threshold moves to a companion envelope bound by digest. |
| `compliance-evidence` | pre | `off` | Stores audit evidence (screenshots, API exports, documents) inside the signed attestation: each file named in the run's compliance-evidence.json manifest must be a product of the same run, and its exact bytes, sha256, media type, source and capture time are embedded. |
| `dagger` | pre | `off` | Records the checks a `dagger check` run executed (name, pass/fail, cache state, per-test results, input content digests), read from Dagger's OpenTelemetry trace through a loopback-only OTLP receiver. |
| `data-inventory` | pre | `off` | Inventories the data stores a repository declares in ent schemas: every table and field at its exact file:line, with StorageKey and Sensitive() where the reader can follow them; per Go package it lists what it saw and did not read. It signs observations only: no complete or ok verdict. No classes; a deterministic recall check for agentic data discovery. |
| `design-signoff` | pre | `off` | Records a human's sign-off on one design document at one git commit: the full text, its sha256 and git blob id, the decision, conditions and the 21 CFR Part 11 §11.50 fields. |
| `docker` | pre + post | `full` | Captures docker build provenance, image references, and layer materials. |
| `docker-bench` | pre + post | `off` | Captures Docker Bench for Security CIS benchmark results. |
| `editor-extensions` | pre | `off` | Inventories the extensions installed for VS Code, VS Code Insiders, Cursor, Windsurf and VSCodium (and their remote servers): id, version, target platform, install source and a sha256 per file, so a verifier can prove an install matches upstream or flag a tampered one. |
| `falco` | pre + post | `off` | Captures runtime security events from Falco (Cloud Native Computing Foundation runtime threat detection). |
| `fleet-change` | pre | `off` | The signed account of one root change jade fleet made on one fleet host: the host by the SSH key that answered, the action by the digest of its definition, the plan, and every step with its status and a redacted, capped output excerpt. A start statement carries the plan before the host is touched; the final names the start it closes. |
| `gcp-iit` | pre | `off` | Captures the GCP Instance Identity Token / metadata server context when running on a GCE VM, GKE node, or other GCP-resident runner. |
| `git` | pre | `off` | Captures git repository state (commit, status, tags, signatures) when run inside a git checkout. |
| `github` | pre | `off` | Captures GitHub Actions runner context (workflow, job, run ID, repository, OIDC token claims) when running inside a GitHub Actions job. |
| `github-review` | pre | `off` | Snapshots GitHub PR review state for the current commit (or an explicit SHA/PR) via the GitHub REST API (token: GH_TOKEN/GITHUB_TOKEN, or `gh auth token` fallback). |
| `gitlab` | pre | `off` | Captures GitLab CI runner context (job, pipeline, project, runner, optional JWT) when running inside a GitLab CI job. |
| `gitlab-review` | pre | `off` | Snapshots GitLab merge request review state for the current commit (approvals bound to the exact sha they approved, approval rules and settings by tier, head pipelines and statuses, unresolved threads) via the GitLab REST API (token: GITLAB_REVIEW_TOKEN, read_api). |
| `go-build` | pre | `full` | Captures Go build provenance (module graph, vcs.revision, build settings) and persists a .gobuild.json sidecar per binary that survives strip(1). |
| `govulncheck` | pre + post | `off` | Captures Go call-graph-aware vulnerability scan results from `govulncheck`. |
| `haskell-build` | pre | `full` | Records the Haskell units (cabal/stack unit ids) a GHC-built product links, read from the product's bytes, plus the GHC version that compiled it. |
| `inspec` | pre + post | `off` | Captures Chef InSpec compliance scan results. |
| `instruction-file` | pre | `off` | Captures the digests of agent instruction files (CLAUDE.md, AGENTS.md, SKILLS.md, .cursorrules, copilot-instructions.md) present in the workspace, plus the principal class of the credential that will sign the attestation. |
| `jenkins` | pre | `off` | Captures Jenkins runner context (job name, node, build ID, URL) when running inside a Jenkins pipeline. |
| `kube-bench` | pre + post | `off` | Captures kube-bench Kubernetes CIS benchmark results. |
| `linkerd-check` | pre + post | `off` | Captures Linkerd service mesh health checks (output of `linkerd check`). |
| `lockfiles` | pre | `off` | Captures dependency lockfile contents (npm/yarn/pnpm/go/Cargo/Python/Ruby/PHP/CocoaPods/Gradle/Haskell) when present in the workspace. |
| `material` |  | `off` | Signs an RFC 6962 content root over captured materials. Generic constructors retain inline leaves. The compact profile omits details unless retention is requested. |
| `maven` | pre | `off` | Captures Maven project metadata (pom.xml coordinates, dependencies) when run in a Maven workspace. |
| `network-flows` | pre | `off` | Records what a cluster's network interfaces logged, as raw flow log rows per capturing interface (source, destination, port, protocol, flows, packets, bytes, rejected), the digest of the pod snapshot supplied, raw coverage and loss counts (no verdict), and blind spots named rather than guessed. Pods are joined in policy, not here. |
| `oci` | pre + post | `light` | Captures OCI image / artifact provenance from docker save, skopeo copy, or OCI image layouts. |
| `oscap` | pre + post | `off` | Captures OpenSCAP compliance / vulnerability scan results. |
| `pip-install` | pre + post | `full` | Captures Python package installation provenance (package name, version, resolved wheel) when `pip install` is invoked. |
| `product` |  | `off` | Signs an RFC 6962 content root over captured products. Compact profiles retain small inventories inline and detach larger or path-lossy inventories. |
| `prowler` | pre + post | `off` | Captures Prowler cloud security posture scan results (AWS / GCP / Azure). |
| `sarif` | post | `off` | Captures SARIF (Static Analysis Results Interchange Format) reports produced by scanners (CodeQL, Semgrep, Brakeman, etc.). |
| `sbom` | pre + post | `off` | Captures SPDX, CycloneDX or syft-json SBOM documents produced by syft, cdxgen, or similar tools. |
| `scubagoggles` | pre + post | `off` | Captures the raw Google Workspace configuration collected by CISA ScubaGoggles (provider settings, not the verdict). |
| `semgrep` | pre + post | `off` | Captures Semgrep SAST findings from Semgrep's native --json report: typed CWE/OWASP, normalized severity, per-finding subjects, and whether the scan completed. |
| `sinkhole-flows` | pre | `off` | Captures HTTP(S) flows collected by the pip-witness sinkhole proxy (intended for pip install observability). |
| `steampipe` | pre + post | `off` | Captures Steampipe SQL-against-cloud-API scan results. |
| `test-results` | post | `off` | Captures JUnit XML test reports and CTRF JSON reports produced by test runners (Go: gotestsum --junitfile junit.xml -- ./... or go-junit-report — plain go test has no JUnit flag; pytest --junitxml, jest-junit, gradle, surefire, etc.). |
| `trivy` | pre + post | `off` | Captures Trivy vulnerability and misconfiguration scan results. |
| `vex` | post | `off` | Captures OpenVEX documents asserting vulnerability statuses (affected, not_affected, fixed, under_investigation). |

## Notes

- `pre` matches before the wrapped command runs (static argv/env/fs/probes).
- `post` matches after the command, using the exec trace + products + materials diff.
- `recommended_trace` tells the runtime how much eBPF tracing the attestor benefits from:
    - `off` — the attestor signs an output file; no tracing strengthens the claim.
    - `light` — only child argv is captured; correlates image refs etc.
    - `full` — full materials / network / file capture; needed for build-process attestations.
