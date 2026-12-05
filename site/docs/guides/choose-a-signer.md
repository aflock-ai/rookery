---
title: Choose a signer
sidebar_position: 1
---

# How to choose a signer

CI/lock supports ten signer providers. This guide is the decision tree, pick the path that matches your environment, then jump to the relevant config detail.

## TL;DR

| Environment | Pick this | Ships in default binary? |
|---|---|---|
| Hosted CI with OIDC (GitHub Actions, GitLab.com, Buildkite, CircleCI; see [per CI platform](#keyless-signing-per-ci-platform)) | **`fulcio`** keyless through the TestifySec Platform: no signer flags ([Fulcio specifics](#fulcio-specifics)) | ✅ default |
| Developer workstation | **`fulcio`** keyless through the TestifySec Platform, as an enrolled agent (`cilock enroll agent`) or as you (`cilock login`) | ✅ default |
| Public Sigstore or your own Fulcio instead of the platform | **`fulcio`** with the [complete alternative flag set](#public-sigstore-alternative) | ✅ default |
| Offline scratch work / no identity available | **`file`**, with `--offline` (alternative; not for production releases) | ✅ default |
| Internal CI/lock development | **`debug-signer`** | builder opt-in |
| Workloads inside a SPIFFE/SPIRE service mesh | **`spiffe`** | builder opt-in |
| AWS-native, want an HSM-backed identity | **`kms/aws`** | builder opt-in |
| GCP-native | **`kms/gcp`** | builder opt-in |
| Azure-native | **`kms/azure`** | builder opt-in |
| HashiCorp Vault user with the Transit engine | **`vault-transit`** | builder opt-in |
| HashiCorp Vault user, simple key-stored mode | **`vault`** | builder opt-in |

The **default `cilock` binary** ships `file`, `fulcio` and `piv`, the three signers that cover most teams' needs while keeping the binary small. The remaining seven (including `debug-signer`) are opt-in via [`rookery-builder`](./build-a-custom-cilock.md):

```bash
rookery-builder --preset cicd \
  --with github.com/aflock-ai/rookery/plugins/signers/fulcio \
  --with github.com/aflock-ai/rookery/plugins/signers/kms/aws \
  --output ./cilock
```

The `cicd` preset carries only the CI-provenance attestors and the `file` signer, so the command adds `fulcio` back to keep keyless signing. If your steps use build-tool attestors such as `maven` or `docker`, add them with `--with` or use `--preset all` (see [Presets](./build-a-custom-cilock.md#presets)).

Same source, same flag names, same wire format — just compiled in only when you ask for them. The slim default dropped the prebuilt binary's transitive dependency tree by roughly 600 Go packages.

If `cilock --help` doesn't show the `--signer-<name>-*` flags you need, you're on the default binary and need to build a variant that includes the signer.

## The decision tree

```
Is the workload running in CI with an OIDC token available?
├── Yes → Is it inside a SPIFFE/SPIRE mesh?
│        ├── Yes → spiffe
│        └── No  → fulcio via the TestifySec Platform (the default: no signer flags)
└── No  → Is it a developer workstation?
         ├── Yes → fulcio via the TestifySec Platform, as an enrolled agent
         │         (`cilock enroll agent`) or as you (`cilock login`)
         └── No → Is it inside a cloud you already have KMS in?
                  ├── AWS  → kms/aws
                  ├── GCP  → kms/gcp
                  ├── Azure → kms/azure
                  └── No → Are you using HashiCorp Vault?
                           ├── Yes, with Transit engine → vault-transit
                           ├── Yes, key-stored          → vault
                           └── No → file (and consider whether you should be in CI at all)
```

## Why prefer keyless?

Both `fulcio` and `spiffe` issue **short-lived certificates** tied to runtime identity. There's no long-lived private key to leak, no rotation schedule to forget, no credential to exfiltrate that's useful from an attacker's laptop.

The two recent supply-chain attacks CI/lock catches at scale (Trivy March 2026, LiteLLM March 2026) both worked by exfiltrating exactly the kind of long-lived credentials that file/KMS signing requires you to store. Keyless signing eliminates that attack surface entirely for the signing keys themselves.

If you can do keyless, do keyless.

## Fulcio specifics

Keyless signing through the TestifySec Platform is the default. With no signer flags, `cilock run` signs against the platform's Fulcio CA (`https://platform.testifysec.com/fulcio`) and timestamps against its TSA (`https://platform.testifysec.com/api/v1/timestamp`):

```bash
cilock run --step build -- go build -o myapp ./
```

Which identity signs depends on what the machine has, in this order:

| The machine has | It signs as | Prerequisite |
|---|---|---|
| An enrolled agent | the agent principal | a person approves `cilock enroll agent` in the browser; the agent cannot complete it |
| A `cilock login` session | the signed-in person's session | `cilock login` on that machine |
| A CI job identity | the CI workload | GitHub Actions: `permissions: { id-token: write }`. GitLab.com, Buildkite, CircleCI: see [per CI platform](#keyless-signing-per-ci-platform) |

With none of these, the run stops before the wrapped command starts: `not signed in to https://platform.testifysec.com; run 'cilock login' first, or pass -k/--signer-file-key-path for a local key (or --offline to skip platform signing)`. Keep the three identities apart: an agent that will run `cilock run` should be enrolled, not left signing under a person's `cilock login`.

Signing is not storage. Whether the evidence is also uploaded to the platform depends on the identity; see [Store attestations](./store-attestations-in-archivista.md). For a self-hosted TestifySec Platform, add `--platform-url` with your platform's URL; the CA, TSA and evidence store are derived from it.

For the GitHub Action, see the [CI quickstart](../getting-started/quickstart-ci.md).

### Alternative: public Sigstore or your own Fulcio {#public-sigstore-alternative}

To sign in another trust domain, leave the platform completely and name the CA and TSA yourself. `--offline` turns off the platform's Fulcio, TSA, evidence upload and platform attestor; naming only a Fulcio would keep the platform TSA and upload.

```bash
cilock run --step build \
  --offline \
  --signer-fulcio-url https://fulcio.sigstore.dev \
  --signer-fulcio-use-http=false \
  --timestamp-servers https://timestamp.sigstore.dev/api/v1/timestamp \
  -o build.bundle.json -- go build -o myapp ./
```

On GitHub Actions the Fulcio signer fetches the job's token itself; elsewhere pass it with `--signer-fulcio-token` or `--signer-fulcio-token-path`. Verify this evidence against the public Sigstore roots, never the platform's. For your own Fulcio, set `--signer-fulcio-url` to your instance. The client defaults to HTTP/REST (`--signer-fulcio-use-http=true`); set `--signer-fulcio-use-http=false` to switch to gRPC.

### Keyless signing per CI platform

A Fulcio CA issues a certificate only for an OIDC issuer it maps to an identity. The TestifySec platform Fulcio (the one `--platform-url` selects) maps the CI issuers below. For these issuers it stamps the same certificate extensions as public Sigstore (`fulcio.sigstore.dev`), so a policy constraint means the same thing with either CA.

| CI | Token issuer | Platform Fulcio | Public Sigstore | CI/lock gets the token |
|---|---|---|---|---|
| GitHub Actions (github.com) | `https://token.actions.githubusercontent.com` | yes | yes | automatically (needs `id-token: write`) |
| GitLab.com | `https://gitlab.com` | yes | yes | automatically, from the job's `id_tokens` variable |
| Buildkite | `https://agent.buildkite.com` | yes | yes | automatically (`buildkite-agent oidc request-token`) |
| CircleCI | `https://oidc.circleci.com/org/<org-id>` | yes | yes | automatically (`circleci run oidc get`) |
| Self-managed GitLab | your GitLab host | **no** | no | not applicable |
| GitHub Enterprise Server | your GHES host | **no** | no | not applicable |
| Jenkins, Azure DevOps | none mapped | **no** | no | not applicable |
| AWS CodeBuild | no workload OIDC token | **no** | no | not applicable |

CI/lock gets the job's OIDC token by itself on all four, with the audience `sigstore` (a token with another audience is refused). With no signer flag, it signs keyless against the platform Fulcio:

- **GitLab.com:** the job must declare the token. CI/lock reads `$SIGSTORE_ID_TOKEN`, the name GitLab's Sigstore example uses; name another variable with `--signer-fulcio-token-env`. If the variable is empty, CI/lock stops and says how to declare it.
- **Buildkite:** CI/lock runs `buildkite-agent oidc request-token --audience sigstore`.
- **CircleCI:** CI/lock runs `circleci run oidc get --claims '{"aud":"sigstore"}'`. It does not use `$CIRCLE_OIDC_TOKEN` or `$CIRCLE_OIDC_TOKEN_V2`: their audience is your organization ID, which Fulcio refuses.

CI/lock reads the token in its own process when it signs, after the wrapped command ends. `--signer-fulcio-token` and `--signer-fulcio-token-path` still take precedence. These runs sign; they do not upload. On GitLab.com, a job that also declares an ID token with audience `https://platform.testifysec.com/archivista` uploads under the job's identity (see [Store attestations](./store-attestations-in-archivista.md)). On Buildkite and CircleCI, uploading to the platform still needs `cilock login`.

```yaml
# GitLab.com (.gitlab-ci.yml)
build:
  id_tokens:
    SIGSTORE_ID_TOKEN:
      aud: sigstore
  script:
    - cilock run --step build -- make build
```

```bash
# Buildkite (command step) or CircleCI (job step)
cilock run --step build -- make build
```

To use public Sigstore instead, use the complete flag set in the [alternative above](#public-sigstore-alternative). Replacing only the Fulcio URL would leave the platform TSA and upload in place.

What the certificate identifies differs per CI. Pin the fields that exist. A constraint on a field that the certificate does not carry fails.

| CI | Subject (URI SAN) and Build Signer URI | Runner environment | Source Repository URI |
|---|---|---|---|
| GitHub Actions | the workflow file that runs the job (`job_workflow_ref`), so a reusable workflow is its own signer | `github-hosted` / `self-hosted` | yes |
| GitLab.com | the top-level pipeline file (`ci_config_ref_uri`). Every job in the pipeline has this identity, so a separate signer job is not a separate signer | `gitlab-hosted` / `self-hosted` | yes |
| Buildkite | SAN: the pipeline (`https://buildkite.com/<org>/<pipeline>`). No Build Signer URI | `buildkite-hosted` / `self-hosted` | **no** (the token names no repository; pin the Run Invocation URI and Source Repository Digest) |
| CircleCI | the pipeline definition. Every job in the pipeline has this identity | **not recorded**: the value is `""` for cloud and self-hosted runners alike | yes (`vcs-origin`, without a scheme, for example `github.com/acme/widget`) |

Always pin the issuer (`certConstraint.extensions.issuer`) together with the identity. The same repository path under a different issuer is a different identity.

The `slsa` attestor names a CI builder (`builder.id`) only for GitHub Actions and GitLab.com jobs whose token came from the issuer in this table. Everywhere else it records the default builder, which claims nothing.

## SPIFFE/SPIRE specifics

For workloads that already have SVID identities from a SPIRE agent. The signer fetches an SVID from the agent's workload API socket and uses the cert as the signing identity.

```bash
cilock run --step build \
  --signer-spiffe-socket-path "unix:///run/spire/sockets/agent.sock" \
  ...
```

The socket path must have a `unix://` or `tcp://` scheme; the bare filesystem path is not accepted.

Pair with policy `certConstraint.uris` containing your SPIFFE ID:

```json
{
  "type": "root",
  "certConstraint": {
    "commonname": "*",
    "dnsnames": ["*"],
    "emails": ["*"],
    "organizations": ["*"],
    "uris": ["spiffe://example.com/build"],
    "roots": ["*"]
  }
}
```

## KMS specifics

KMS signing needs a rookery-builder binary that links the backend for your key's scheme (`presets/all`, or `--with` the `plugins/signers/kms/{aws,gcp,azure}` or `plugins/signers/vault-transit` module); see [build a custom CI/lock](./build-a-custom-cilock.md). The default `cilock` links none, so it has no `--signer-kms-*` flags and rejects `--signer-kms-ref` as an unknown flag.

KMS signers use a URI-based reference scheme borrowed from Sigstore Cosign. The same URI works as the `--signer-kms-ref` flag and as the `publickeyid` in a policy:

| Provider | URI form |
|---|---|
| AWS | `awskms:///arn:aws:kms:<region>:<account>:key/<key-id>` (note the triple slash; the alternative `awskms://[endpoint]/[ID/ALIAS/ARN]` lets you target a non-default endpoint such as LocalStack) |
| GCP | `gcpkms://projects/<proj>/locations/<loc>/keyRings/<ring>/cryptoKeys/<key>/cryptoKeyVersions/<v>` (`/versions/<v>` shorthand also accepted; the whole version suffix is optional and resolves to the key's primary version) |
| Azure | `azurekms://<vault-name>.vault.azure.net/<key>[/<key-version>]` |

```bash
cilock run --step build \
  --signer-kms-ref "awskms:///arn:aws:kms:us-east-2:111122223333:key/1234abcd-..." \
  ...
```

Authentication uses each cloud provider's standard credential resolution, no extra `cilock` config needed. For full flag detail (custom endpoints, profile selection, etc.) see [signing & identity](../concepts/signing-and-identity.md#kms-signers-uri-scheme).

For air-gapped verification where the KMS service isn't reachable from the verifier, embed the base64-encoded PEM public key directly in the policy alongside the `publickeyid` URI.

## Vault specifics

Two distinct Vault signers, two different flag namespaces, two different Vault engines. Pick by engine:

**`vault-transit`** uses Vault's [Transit secrets engine](https://developer.hashicorp.com/vault/docs/secrets/transit) for signing-as-a-service. The key stays in Vault; CI/lock asks Vault to sign the payload digest. Configure via the `kms-hashivault` provider:

```bash
cilock run --step build \
  --signer-kms-ref "hashivault://my-signing-key" \
  --signer-kms-hashivault-addr "https://vault.internal:8200" \
  --signer-kms-hashivault-token-file /run/secrets/vault-token \
  ...
```

This calls `PUT /v1/transit/sign/<key>/<hash>` under the hood (verified by tracing a failed run against a nonexistent host).

**`vault`** uses Vault's [PKI secrets engine](https://developer.hashicorp.com/vault/docs/secrets/pki). Each invocation asks Vault to issue a short-lived X.509 certificate for the role, similar in spirit to Fulcio:

```bash
cilock run --step build \
  --signer-vault-url "https://vault.internal:8200" \
  --signer-vault-token "$VAULT_TOKEN" \
  --signer-vault-role build-signer \
  ...
```

This calls `POST /v1/pki/issue/<role>` under the hood. Pick this when you want Vault-managed identity but cert-based rather than long-lived-key-based signing.

Most teams pick `vault-transit`. Pick `vault` when you already have a Vault PKI engine standing up build identities.

## File specifics

A local PEM-format key file. Useful for local dev and CI environments without OIDC support, but **not recommended for production releases:** there's a long-lived private key to manage, rotate, and protect.

```bash
cilock run --step build \
  --signer-file-key-path ./signing.key \
  --signer-file-cert-path ./signing.crt \
  ...
```

If you find yourself using `file` in production CI, the question to ask is: why don't I have OIDC available here? GitHub Actions, GitLab CI, AWS, GCP, and Azure all expose OIDC tokens. To move such a job to keyless signing, see [Move off a key in a masked CI variable](#move-off-a-key-in-a-masked-ci-variable).

## Move off a key in a masked CI variable

A common setup on locked-down runners: the cloud key vault exists, the runners may not reach it, so the job signs with a key pair kept in a masked CI variable and passed with `--signer-file-key-path`. That key lives until someone rotates it, anyone who can edit the job can print it, and a signature made with it names no job.

Such a runner can sign keylessly when three things hold: it reaches the platform URL (Fulcio, the TSA and the evidence store are all served there, and the upload needs it anyway), its CI issuer is one the platform Fulcio maps ([per CI platform](#keyless-signing-per-ci-platform)), and, on GitHub Actions, Buildkite and CircleCI, it reaches the provider's OIDC token endpoint. The certificate lives minutes and names the job that ran.

### What CI/lock and verify tell you today

- **`cilock run`** in a detected CI job logs one warning when any `--signer-file-*` flag is set: the key sits where the job can read it, and what keyless signing needs instead. The run still signs as asked. KMS, Vault and SPIFFE signers get no warning, because their key does not sit in the job.
- **`cilock verify`** passes the step as before, then reports each passing step whose passing collections were signed only by a raw key or by a certificate valid for more than 24 hours. Each one gets a `WARNING:` line on stderr. With `--format json` the verdict carries `weakSigners`:

```json
"weakSigners": [
  {
    "step": "build",
    "signers": [ { "keyId": "3f1c...", "kind": "raw-key" } ]
  }
]
```

`kind` is `raw-key` (a bare public key, no certificate) or `long-lived-certificate` (a certificate valid for more than 24 hours, such as a CA certificate kept beside a file key). The report reads only the signers verify accepted, never anything the signer wrote about itself. A raw key held in a KMS shows as `raw-key` too: from the signature alone, verify cannot tell a KMS key from a file key, and it does not pretend to. A step with at least one short-lived certificate among its passing signers is not listed. The field is absent when no step is weak.

The report is advisory: it changes no verdict. To refuse raw keys for a step outright, give the step no `publickey` functionary, only `root` functionaries with a `certConstraint`.

### Migration steps

1. **Open egress to the platform URL** (it is already needed for the upload). On GitHub Actions, Buildkite and CircleCI, CI/lock fetches the job's token at signing time, so also allow the provider's OIDC token endpoint. GitLab.com hands the token to the job as a variable and needs no extra egress.
2. **Give the job an OIDC token with audience `sigstore`.**
   - GitLab.com: declare it under `id_tokens:` with `aud: sigstore` (see [per CI platform](#keyless-signing-per-ci-platform)).
   - GitHub Actions: add `id-token: write` to the job's existing `permissions:`. A `permissions:` block sets every scope it does not name to `none`, so keep `contents: read` (or whatever the job already had) beside it, or `actions/checkout` fails on a private repository.
   - Buildkite and CircleCI: nothing to declare.
3. **Drop `-k` and every `--signer-file-*` flag** from the `cilock run` line. With no signer flag, CI/lock signs keylessly through the platform.
4. **Pin the job in the policy.** Replace the step's `publickey` functionary with a `root` functionary whose `certConstraint` names the issuer and the job identity for your CI (table above).
5. **Confirm with verify.** Run `cilock verify --format json` on a new build's evidence. The step should pass and be absent from `weakSigners`.
6. **Delete the masked variable** and revoke the old key once no policy still lists it.

Self-managed GitLab, GitHub Enterprise Server and Azure DevOps issuers are not mapped by the platform Fulcio (see the table above), so this path does not apply to them yet; Jenkins jobs use a registered issuer ([Jenkins job identity](./jenkins-job-identity.md)). A job with no OIDC token and no signer flag is refused before the build starts. CI/lock has no fallback that signs later, because a signer that did not watch the build cannot vouch for it.

## Mixing signers across pipelines

Different steps can use different signers, the verifier resolves each step's collection against that step's `functionaries` independently. A common pattern:

| Step | Signer | Why |
|---|---|---|
| `build` | `fulcio` (keyless) | Runs in CI, has OIDC |
| `policy-sign` | `kms/aws` (long-lived) | Policy is signed once at policy-publish time, away from CI |
| `release-promotion` | `kms/aws` (long-lived) | Promotion gate runs as a service account, not a CI workflow |

By default one signer signs each envelope. Pass `--countersign` to sign the same envelope with every configured signer: with a platform session or CI identity, the platform keyless certificate signs and each `--signer-*` key adds its own signature, each with its own timestamps (`cilock/internal/options/countersign.go`). See [countersign an attestation](./countersign-an-attestation.md).

## Parity with Witness

The CI/lock signer surface is a **superset** of the upstream Witness signer surface; everything Witness supports, CI/lock supports with the same flag namespaces. CI/lock adds two:

| Provider | Witness | CI/lock | Notes |
|---|---|---|---|
| `file` | ✓ | ✓ | CI/lock adds `--signer-file-key-passphrase` / `--signer-file-key-passphrase-path` for encrypted PEMs. |
| `fulcio` | ✓ | ✓ | CI/lock adds `--signer-fulcio-use-http` (HTTP/REST vs. gRPC; defaults to HTTP). |
| `spiffe` | ✓ | ✓ | Identical. |
| `vault` (PKI engine) | ✓ | ✓ | Identical. |
| `kms/aws` | ✓ | ✓ | Identical. |
| `kms/gcp` | ✓ | ✓ | Identical. |
| `kms/azure` | ✓ | ✓ | Identical. |
| `vault-transit` (`kms/hashivault`) | ✓ | ✓ | Uses Vault's Transit engine instead of PKI. |
| `piv` | (none) | ✓ | Cilock-only; signs with a key on a PIV token such as a YubiKey. In the default binary. |
| `debug-signer` | (none) | ✓ | Cilock-only; ephemeral keypair for development. |

For the eight shared providers, the Witness docs are an authoritative reference; CI/lock's wire format and flag names are identical.

## See also

- [Signing & identity concept](../concepts/signing-and-identity.md), full mental model
- [Choose a signer for the GitHub Actions tutorial](../tutorials/github-actions-pipeline.md)
- [Witness KMS signer docs](https://github.com/in-toto/witness/blob/main/docs/signers/kms.md), schema-compatible upstream reference for the shared `file`, `fulcio`, `spiffe`, `vault`, `kms/{aws,gcp}` providers
