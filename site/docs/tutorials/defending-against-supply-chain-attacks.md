---
title: Defending against supply-chain attacks
sidebar_position: 1
---

# Defending against supply-chain attacks

This tutorial walks through three real supply-chain compromises, `tj-actions/changed-files` (March 2025), `aquasecurity/trivy-action` (March 2026), and `litellm` on PyPI (March 2026), and shows how CI/lock's three-layer defense stops each one. The detection logic is the same across all three; only the delivery vector changes.

## The attacks share a playbook

| Attack | Vector | Encoding | Exfiltration |
|---|---|---|---|
| **tj-actions** (Mar 2025) | Mutable Git tag rewrite | base64 | HTTPS POST to attacker domain |
| **Trivy** (Mar 19, 2026) | 75 force-pushed Git tags | base64 (single layer) | HTTPS POST to typosquat domain |
| **LiteLLM** (Mar 24, 2026) | Compromised PyPI versions, `.pth` autoload | base64 (double layer) | HTTPS POST to typosquat domain |

All three followed the same four-stage kill chain: compromise the source, hide a payload, harvest credentials from the runner (env vars, SSH keys, cloud creds, k8s configs), encrypt with AES-256-CBC + RSA-4096, exfiltrate.

When the encryption scheme, exfiltration pattern, and credential targets are this similar across attacks, you're not looking at independent attackers, you're looking at a toolkit being reused.

## Layer 1: Prevention: don't run the compromised code

The `tj-actions` and Trivy attacks both worked because workflows referenced actions by mutable tag. When the attacker gained write access (via stolen maintainer credentials), they moved the tags to point at malicious commits. Every workflow using the tag immediately ran the compromised code on its next trigger.

**Fix:** require SHA pinning + an approved-source allowlist, enforced by Rego policy.

```yaml
# ❌ VULNERABLE: mutable tag can be moved to malicious code
- uses: actions/checkout@v4

# ✅ SAFE: immutable commit SHA, audited once
- uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v4
```

When cilock-action wraps another action (its `action-ref` input), the `github-action` attestation records `actionref: <full ref>` and `refpinned: true` when the ref is a 40-character commit SHA (the field is left out when it is not), and the action emits a GitHub Actions warning annotation for an unpinned ref. A `command` step records neither field. A signed Rego policy decides whether the build is allowed:

```rego
# policy-source-restrict.rego (verbatim from 43-trivy-attack-detection)
package cilock.verify

deny[msg] {
    ref := input.actionref
    not startswith(ref, "actions/")
    not startswith(ref, "chainguard-dev/")
    msg := sprintf("Action from untrusted source: %s", [ref])
}

deny[msg] {
    not input.refpinned
    msg := sprintf("Action ref not pinned to SHA: %s", [input.actionref])
}
```

This is the actual policy used in [`attestor-compliance-examples/43-trivy-attack-detection`](https://github.com/aflock-ai/attestor-compliance-examples/blob/main/43-trivy-attack-detection/policy-source-restrict.rego), where the `verify-source-policy` job confirms it denies `actions/setup-node@v4` (allowed source, but unpinned tag).

### What to do instead of trivy-action

The cleanest defense against the trivy-action compromise isn't to "pin trivy-action better", it's to stop using trivy-action and wrap the trivy CLI itself with `cilock run`. This is exactly what trivy-action does internally, but with full attestation capture and no third-party action in the critical path.

**Prerequisites:** `cilock` on the runner ([Installation](../getting-started/installation.md)), a job with `permissions: { id-token: write, contents: read }`, and a repository connected to your TestifySec Platform tenant. With no signer flags, CI/lock signs keyless against the TestifySec Platform Fulcio with the job's GitHub OIDC token, timestamps against the platform TSA, and uploads the evidence to the platform under the job's own identity. If the platform refuses the upload, the run fails with the evidence kept on disk. To keep the evidence only as a file, add `--enable-archivista=false`.

```yaml
- name: Build image to scan
  run: docker build -t example-api:test .

- name: Install Trivy CLI (pinned release, checksum verified)
  env:
    TRIVY_VERSION: 0.76.0
    TRIVY_SHA256: e24b1c51293c1b15e4ba8d45bbc7891ba053f90278ec2698f3562c993e145fe7
  run: |
    curl -sSfLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    echo "${TRIVY_SHA256}  trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" | sha256sum -c -
    mkdir -p "$RUNNER_TEMP/bin"
    tar -xzf "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -C "$RUNNER_TEMP/bin" trivy
    echo "$RUNNER_TEMP/bin" >> "$GITHUB_PATH"

- name: Trivy scan wrapped with cilock
  run: |
    cilock run --step trivy-scan \
      --attestations cred-leak,environment,git \
      --outfile trivy-attestation.json \
      -- trivy image --format sarif --output trivy-results.sarif \
           --severity CRITICAL,HIGH example-api:test
```

The install step pins a released Trivy version and refuses the tarball unless its SHA-256 matches the digest written in the workflow, so a moved tag or a replaced release asset fails the job instead of running. Do not fetch the digest from the same release at run time: whoever can replace the asset can replace the checksums file. When you bump `TRIVY_VERSION`, take the new digest from that release's `trivy_<version>_checksums.txt` and check it against the asset you download.

To sign in the public Sigstore trust domain instead, add `--offline` (no platform Fulcio, TSA or upload) together with `--signer-fulcio-url https://fulcio.sigstore.dev --signer-fulcio-use-http=false --timestamp-servers https://timestamp.sigstore.dev/api/v1/timestamp`, and verify against the public Sigstore roots. On GitHub Actions CI/lock still fetches the job's token for that Fulcio itself.

You get the same trivy scan, plus signed attestations of what trivy actually did, plus cred-leak running over its output, and zero exposure to a future trivy-action tag rewrite. The wrapping pattern comes from the `wrap-real-trivy` job in [`43-trivy-attack-detection/protected-workflow.yml`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/43-trivy-attack-detection/protected-workflow.yml).

For PyPI/npm/maven dependencies, the equivalent is a hash-pinned lock file:

```rego
deny contains msg if {
    some step in input.steps
    step.command == "pip install"
    not step.flags["require-hashes"]
    msg := "pip install must use --require-hashes"
}
```

If the LiteLLM 1.82.8 wheel hash didn't match the lock file, the build stops before the `.pth` payload ever lands in `site-packages/`.

## Layer 2: Content detection: catch the encoded payload

Prevention isn't sufficient on its own. A trusted source can be compromised. A maintainer might re-pin to a malicious commit. A human override might let an unapproved action through.

When the malicious code does run, the LiteLLM attacker's playbook was to encode the credential stealer in **double base64**:

```python
# litellm_init.pth
import base64; exec(base64.b64decode(base64.b64decode(
    "VVZSS1IxUXlSWGhpUkZKb1VtMW9jMWxyWkZOT1..."  # 34KB
)))
```

A grep for `AWS_ACCESS_KEY` against the `.pth` file finds nothing. A grep against the first base64 decode also finds nothing, the inner content is *also* base64. The credential patterns only become visible at depth 2.

CI/lock's [`cred-leak`](../concepts/attestors.md#secretscan-attestor) attestor (formerly `secretscan`) recursively decodes through encoded content (default 3 layers, configurable via `--attestor-cred-leak-max-decode-layers`) and runs Gitleaks pattern matching at every depth:

```go
// rookery/plugins/attestors/secretscan/scanner.go
if currentDepth < a.maxDecodeLayers {
    for _, scanner := range defaultEncodingScanners {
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

Add it to your pipeline with the `cred-leak` attestor (formerly `secretscan`; that spelling is removed in cilock 6.0) and its fail-closed flag. The action has no input for that flag and refuses `cilock-args`, so run the CLI for this step:

```yaml
- name: install
  run: |
    cilock run --step install \
      --platform-url "${{ vars.CILOCK_PLATFORM_URL }}" \
      -a environment,git,github,cred-leak \
      --attestor-cred-leak-fail-on-detection \
      -- pip install -r requirements.txt
```

When TestifySec reproduced the TeamPCP credential harvesting pattern in CI with the attestor enabled (then named `secretscan`), the result was 4 findings (`github-pat` and `private-key` at depth 0, plus duplicates at depth 1 from the decoded stealer output) and the build was blocked.

## Layer 3: Behavioral detection: catch what the attacker does

The most sophisticated variant of the TeamPCP stealer was designed to be covert: credentials went directly to files, never to stdout. `cred-leak` alone would miss it, there's nothing in the command output to match against.

This is what `--trace` is for. When enabled, CI/lock traces the wrapped command via eBPF where available (falling back to ptrace+seccomp otherwise) to record every file each process opens, plus suspicious syscalls (`ptrace`, `memfd_create`, `mount`, `clone`). The credential-harvesting filesystem fingerprint is what you policy against, no need to see the credential content:

```rego
# policy-trace-behavioral.rego (adapted from 43-trivy-attack-detection)
package cilock.verify

import rego.v1

deny contains msg if {
    some proc in input.processes
    some file in object.keys(proc.openedfiles)
    startswith(file, "/tmp/runner_collected")
    msg := sprintf("Suspicious file access: process %s (PID %d) opened %s, matches credential harvesting pattern",
        [proc.program, proc.processid, file])
}

deny contains msg if {
    some proc in input.processes
    some file in object.keys(proc.openedfiles)
    file == "/proc/self/environ"
    msg := sprintf("Suspicious file access: process %s (PID %d) read /proc/self/environ, environment variable harvesting indicator",
        [proc.program, proc.processid])
}
```

These are the actual rules from [`43-trivy-attack-detection/policy-trace-behavioral.rego`](https://github.com/aflock-ai/attestor-compliance-examples/blob/main/43-trivy-attack-detection/policy-trace-behavioral.rego). The `verify-trace-behavioral` job in that repo's workflow confirms they fire against a covert attack that writes harvested credentials to `/tmp/runner_collected_<pid>.txt` and reads `/proc/self/environ`, exactly the TeamPCP fingerprint. These rules read the `command-run/v0.1` shape that cilock-action v1.0.4 (the version pinned below) emits: `processes[].openedfiles` keyed by path, and `proc.program`. The current `cilock` CLI emits `command-run/v0.2`, where `processes[].openedFiles` is a list of `{pathId, digestId}` indexes into the top-level `paths[]` and the process name is `comms[commId]`. Against v0.2 evidence these two rules match nothing, so rewrite them for that shape before you rely on them.

A legitimate `pip install` does not read `/.ssh/`, `/.aws/`, and `/.kube/config`. A legitimate test runner does not write to `/tmp/runner_collected_*`. The behavioral signature has essentially zero false-positive rate inside a typical CI step.

Enable it on the steps where third-party code actually runs:

```yaml
- uses: aflock-ai/cilock-action@d39bb9b17e392520f9e7eef17cf355c027a5c283 # v1.0.4
  with:
    step: install
    command: pip install -r requirements.txt
    attestations: environment git github
    platform-url: ${{ vars.CILOCK_PLATFORM_URL }}   # your administrator-approved origin
    trace: "true"
```

Trace adds roughly **36% overhead** on an `npm install` workload (5.1s → 6.9s in TestifySec's measurements), so enable it selectively rather than universally.

## With and without CI/lock

| Scenario | Without CI/lock | With CI/lock |
|---|---|---|
| Compromised action runs | CI executes blindly | Layer 1 policy denies, unpinned/unapproved ref |
| Encoded credential stealer in stdout | Credentials exfiltrated; no record | Layer 2 `cred-leak` recursive decoder catches the payload |
| Covert file-based harvest | Credentials exfiltrated; no record | Layer 3 trace + behavioral OPA catches the filesystem pattern |
| After the fact | No forensic trail; rotate everything | Signed attestation: which files were accessed by which process |

## A cred-leak policy as an alternative to fail-on-detection

The finding lands in the attestation either way — `--attestor-cred-leak-fail-on-detection` only decides *when* the build is rejected, never *whether* the evidence is recorded. If you'd rather reject at *verify* time than at run time, drop the flag and attach this Rego rule to the step's `https://aflock.ai/attestations/cred-leak/v0.2` attestation instead:

```rego
# policy-cred-leak.rego (adapted from policy-secretscan.rego in 43-trivy-attack-detection)
package cilock.verify

import rego.v1

# Deny any step where cred-leak found credentials
deny contains msg if {
    pred := object.get(input, "attestation", input)
    some finding in pred.findings
    msg := sprintf("Secret detected: %s (%s)", [finding.ruleId, finding.location])
}
```

Useful when you want cred-leak findings recorded as evidence on every build but only blocked at the release gate.

## Cryptographic verification: not just logging

By default every CI/lock attestation is signed with a short-lived certificate from the TestifySec Platform Fulcio (tied to the job's GitHub Actions OIDC identity), timestamped by the platform TSA (RFC 3161), and verified against a signed Rego policy. `cilock verify` validates the signature chain, checks the timestamp, and evaluates the policy. If anything fails, the release is blocked.

This is **not audit logging**. It's cryptographic proof of what ran, when it ran, what it produced, and whether it met policy, with a tamper-evident chain from the runner to the policy decision.

## What this doesn't cover

CI/lock is detection-and-policy, not real-time prevention. Read the [trust model](../concepts/trust-model.md#detection-vs-real-time-prevention) page for the honest version of what each layer can and can't catch. The headline limitations:

- **Detection is post-execution.** Exfiltration during a step has already happened by the time policy runs. CI/lock blocks the *release* of the affected artifact and produces forensic evidence, Layer 1 is what reduces the chance of the malicious step running at all.
- **Network egress is observed, not blocked.** `--trace` records every connection (destination IP, port, TLS SNI) as evidence and policy can fail the build on a bad destination, but CI/lock doesn't block traffic in flight — an inline egress proxy like [StepSecurity Harden-Runner](https://github.com/step-security/harden-runner) does.
- **`--trace` runs only on Linux and macOS, and macOS coverage is partial.** On macOS it records execs and the working-directory reads the sandbox permitted, not every file a process opens.
- **CI/lock attests builds, not endpoints.** It does not detect or stop an attack on a developer laptop or a production server; that takes endpoint protection and runtime EDR.

## Further reading

TestifySec blog posts on the underlying attacks:

- [The One Architecture Decision That Protects Your High-Value Secrets](https://testifysec.com/blog/ci-cd-isolation-protecting-secrets), CI/CD isolation, the two-pipeline pattern, and how CI/lock provides the proof layer.
- [75 Poisoned Tags and Nobody Noticed](https://testifysec.com/blog/cilock-action-supply-chain-attacks), the Trivy attack and the three-layer defense, with reproductions in a live GitHub Actions pipeline.
- [A `.pth` File, 34KB of Base64, and Every Secret You Have](https://testifysec.com/blog/cilock-litellm-supply-chain-attack), the LiteLLM attack and how the same three layers apply to a different vector.
