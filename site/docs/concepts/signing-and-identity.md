---
title: Keyless CI/CD provenance signing with Fulcio & OIDC
description: How CI/lock signs in-toto attestations — keyless with Sigstore Fulcio and CI OIDC (GitHub Actions, GitLab CI) or with a file key — and how policy functionaries decide which signer is trusted to sign for each step.
sidebar_position: 4
---

# Signing & identity

A **signer** is the cryptographic identity used to sign an attestation. In policy, the signer is what gets evaluated against a **functionary:** the policy's declaration of who is allowed to sign for a given step.

The verifier's question is always:

> Does the signer of this evidence match a trusted functionary for this step?

## Signers in the `cilock` binary

Ten signer providers exist as Go modules in rookery. The default prebuilt `cilock` binary ships three of them (`file`, `fulcio`, `piv`); the other seven are opt-in via [`rookery-builder`](../guides/build-a-custom-cilock.md).

| Signer | Type | In default binary? | When to pick it |
|---|---|---|---|
| **`fulcio`** | Keyless (Sigstore) | ✅ default | The default: with no signer flags, `cilock run` signs against the TestifySec Platform's Fulcio CA and TSA as an enrolled agent, a `cilock login` session, or a CI job whose OIDC issuer the platform maps (GitHub Actions, GitLab.com, Buildkite, CircleCI; [per CI platform](../guides/choose-a-signer.md#keyless-signing-per-ci-platform)). Public Sigstore is a [labelled alternative](../guides/choose-a-signer.md#public-sigstore-alternative). |
| **`file`** | Local key file | ✅ default | Local development, CI without OIDC. Not recommended for production releases. |
| **`piv`** | Hardware token (PIV smart card / YubiKey) | ✅ default | Signing with a key held on a PIV hardware token. |
| **`debug-signer`** | Debug | builder opt-in | Development and integration testing. |
| **`spiffe`** | Keyless (SPIFFE/SPIRE) | builder opt-in | Workloads in a SPIFFE-enabled mesh that already have SVID identities. |
| **`kms/aws`** | Cloud KMS | builder opt-in | Long-lived AWS-managed identity, HSM-backed keys. |
| **`kms/gcp`** | Cloud KMS | builder opt-in | Long-lived GCP-managed identity. |
| **`kms/azure`** | Cloud KMS (Azure Key Vault) | builder opt-in | Long-lived Azure-managed identity. |
| **`vault`** | HashiCorp Vault | builder opt-in | Vault-issued signing keys. |
| **`vault-transit`** | HashiCorp Vault Transit engine | builder opt-in | Centralized signing-as-a-service via Vault Transit. |

The slim default keeps the prebuilt binary's transitive dependency tree about 600 Go packages smaller. To enable a builder-opt-in signer, add `--with github.com/aflock-ai/rookery/plugins/signers/<name>` to a `rookery-builder` build, or use `--preset all`.

The `minimal` and `cicd` presets carry only the file signer and a handful of attestors, so a `--preset cicd` build also needs `--with .../plugins/signers/fulcio` for keyless signing and `--with` for each attestor you use (`cilock attestors list` shows what a build has). See [Build a custom CI/lock](../guides/build-a-custom-cilock.md).

For the full decision tree, see [Choose a signer](../guides/choose-a-signer.md).

## Keyless signing: Fulcio and SPIFFE

**[Fulcio](https://github.com/sigstore/fulcio)** is the Sigstore certificate authority. It issues short-lived signing certificates tied to CI identity by exchanging a CI runtime's OIDC token (e.g. the `id-token` GitHub Actions provides) for a certificate valid for a few minutes, long enough to sign, short enough that there's nothing meaningful to steal. No long-lived private key to manage.

The OIDC subject, not the presence of a terminal or browser, determines the
principal. Ambient workflow OIDC identifies the workload. An enrolled agent
(`cilock enroll agent`, approved by a person at AAL2) signs under its own
SPIFFE ID, never as the person. A person's stored `cilock login` credential mints a
token naming their email at the assurance level the login reached, AAL2 by default (AAL1 in a
tenant that opts out). The stored-session exchange proves neither human
presence nor a stable agent identity: the level describes the login, not each
signature. An agent must not use a person's login,
and the principal is never selected by caller-supplied `human: true`. Signing a policy proves authorship of
its exact bytes; it does not activate that policy for a Pushgate repository.

**[SPIFFE/SPIRE](https://spiffe.io/)** is the alternative for workloads inside a service mesh. Identity is encoded as a SPIFFE ID URI on the certificate (e.g. `spiffe://example.com/step1`). Witness/cilock policies can require functionaries by SPIFFE URI directly, see the [policy SPIFFE example](https://github.com/in-toto/witness/blob/main/docs/concepts/policy.md).

## KMS signers (URI scheme)

KMS signers use a URI-based reference scheme borrowed from Sigstore Cosign:

- **AWS:** `awskms:///arn:aws:kms:us-east-2:111122223333:key/1234abcd-...` (note the triple slash)
  Also supports key ID, alias name, alias ARN, and custom endpoints (e.g. localstack) via `awskms://[endpoint]/[ID/ALIAS/ARN]`.
- **GCP:** `gcpkms://projects/$PROJECT/locations/$LOCATION/keyRings/$KEYRING/cryptoKeys/$KEY/cryptoKeyVersions/$KEY_VERSION`. The `cryptoKeyVersions/$VERSION` suffix (and its `versions/$VERSION` shorthand) is optional and resolves to the key's primary version when omitted.
- **Azure Key Vault:** `azurekms://<vault-name>.vault.azure.net/<key>[/<key-version>]`. The host segment is specifically the vault's DNS name, not an arbitrary URI.

Authentication uses each cloud provider's standard credential resolution. A KMS reference URI can also be used as a `publickeyid` in a policy, so the verifier knows to fetch the public key from the KMS service. For air-gapped verification, a base64-encoded PEM public key can be embedded in the policy directly.

## What the verifier checks

When `cilock verify` runs against a policy, it checks identity by asking:

- Is the signature valid for the envelope?
- Does the signer's certificate or public key match a trusted functionary for this step?
- For X.509 functionaries: do the certificate constraints (commonname, dnsnames, emails, organizations, SPIFFE URIs, trusted roots) match?

For long-term integrity, verifying a years-old signature whose certificate has long since expired, see [Timestamping](./timestamping.md).
