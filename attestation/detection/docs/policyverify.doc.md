---
title: policyverify
description: The cilock policyverify attestor emits a SLSA Verification Summary Attestation recording the outcome of a cilock verify run against a signed policy, signed into in-toto evidence.
sidebar_position: 29
examples_repo: 41-policyverify
---

Emits a SLSA Verification Summary Attestation (VSA) recording the outcome of a `cilock verify` run against a signed policy.

## What it captures

The attestor embeds `slsa.VerificationSummary` and serializes per the SLSA VSA v1 spec:

- `verifier.id`: the fixed URI `https://aflock.ai/cilock/verify/policy@v1`. It names the kind of verifier, not who ran it.
- `timeVerified`: wall-clock timestamp captured when `Attest` finishes verification.
- `resourceUri`: the verified artifact: the first subject's `sha256:<hex>`, or its first digest by name when it has no sha256. Empty when verify ran with no artifact subject.
- `policy.uri`: the policy's payload type: `https://aflock.ai/policy/v0.1` for a v0.1 or legacy witness policy, `https://aflock.ai/policy/v0.2` for a v0.2 policy. The policy's content identity is in `policy.digest`.
- `policy.digest`: digest set computed from the policy DSSE envelope payload (the canonical policy bytes that were signature-verified).
- `inputAttestations[]`: for every policy step, each passing collection's `Reference` URI plus a computed digest. When verification *fails*, rejected collections are also included so downstream consumers can see what was considered.
- `verificationResult`: `"PASSED"` or `"FAILED"`, derived from the policy engine's `accepted` return value.
- `verifiedLevels`: `["SLSA_BUILD_LEVEL_UNEVALUATED"]` on a pass, since a policy check assesses no SLSA level, and `["FAILED"]` on a failure.

Fields outside the SLSA predicate:

- `stepResults[]`: one entry per policy step, sorted by step name: `step`, `passed[]` (collection references) and `rejected[]` (`reference`, `collection`, `reason`, plus `denies[]` with the Rego deny messages when the rejection was a policy denial). Read deny messages here.
- `denyReasons[]`: per-collection rejection records (`reference`, `collection_name`, `message`). The Judge platform's verifier fills it; `cilock verify` leaves it empty and signs the same detail as `stepResults[]`.

Subjects emitted by the attestor (via the `Subjecter` interface):

- One `artifact:<digest>` entry per subject digest supplied to verify.
- One `policy:<uri>` entry pointing at the verified policy.

The statement that `cilock verify --vsa-outfile` writes does not use these. Its subjects are the verified artifacts named as given: the `--artifactfile` or `--directory-path` value, or the `--subjects` value itself (`sha1:<sha>` stays `sha1:<sha>`).

## When to use

Run as part of `cilock verify` at a release or deploy gate. The resulting VSA is a portable, signed statement that "this policy passed against these subjects at this time." Downstream consumers (admission controllers, deploy pipelines, auditors) can trust the VSA without re-fetching the full evidence chain or re-running the policy engine.

## Flags

None. The attestor is configured programmatically by `cilock verify` via setter methods (`SetPolicyEnvelope`, `SetSubjectDigests`, `SetCollectionSource`, `SetPolicyVerificationOptions`, `SetAiServerURL`, `SetKMSProviderOptions`) — there are no user-facing attestor flags.

## Output shape

```json
{
  "verifier": { "id": "https://aflock.ai/cilock/verify/policy@v1" },
  "timeVerified": "2026-05-21T12:34:56Z",
  "resourceUri": "sha256:...",
  "policy": {
    "uri": "https://aflock.ai/policy/v0.1",
    "digest": { "sha256": "..." }
  },
  "inputAttestations": [
    { "uri": "...", "digest": { "sha256": "..." } }
  ],
  "verificationResult": "PASSED",
  "verifiedLevels": ["SLSA_BUILD_LEVEL_UNEVALUATED"],
  "stepResults": [
    { "step": "build", "passed": ["..."], "rejected": [] }
  ]
}
```

## Gotchas

- **Verify-type only.** `RunType` is `attestation.VerifyRunType`, so this attestor cannot be selected inside `cilock run`. It is wired in automatically by `cilock verify`.
- **Policy identity, not policy contents.** The VSA records the policy envelope digest plus the predicate-type URI in `policy.uri` — it does not embed the policy body. Consumers must dereference the digest against their policy store.
- **Verifier ID is fixed.** The `verifier.id` is always `https://aflock.ai/cilock/verify/policy@v1`; it does not reflect the signing identity or hostname of the verifier. The envelope's signature says who verified.
- **Rejected attestations only listed on failure.** When `verificationResult == "PASSED"`, `inputAttestations` contains only the passing collections that satisfied each step.
- **A root's `leafAlgorithms` binds the evidence too.** When a policy root declares `leafAlgorithms`, every collection signed by a leaf that chains to that root (through any of the policy's roots) is checked under the one declared id its key fits, never the scheme the key implies. A leaf whose key fits none or several of the declared ids, or whose signature does not verify under the declared id, does not verify: the collection is rejected, and the step fails unless another collection passes. A root with no `leafAlgorithms` keeps the scheme inferred from the leaf's key.
- **Policy signature is verified first.** If the policy envelope signature fails to verify, `Attest` returns an error before any VSA is produced — no failed VSA is emitted for signature-level failures.

## CLI example

`cilock verify` runs this attestor; `--vsa-outfile` writes the VSA, signed when signer flags are given:

```bash
cilock verify -p policy.signed.json -k policy-pub.pem \
  -f app.tar --attestations attestation.json \
  --signer-file-key-path key.pem \
  --vsa-outfile app.vsa.json
```

The example-repo entry is at [https://github.com/aflock-ai/attestor-compliance-examples/tree/main/41-policyverify](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/41-policyverify).

## See also

- [Catalog row](../reference/attestor-catalog)
- [Verify in a release gate](../guides/verify-in-a-release-gate)
- [SLSA VSA spec](https://slsa.dev/spec/v1.0/verification_summary)
