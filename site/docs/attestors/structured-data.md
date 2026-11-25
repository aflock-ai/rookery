---
title: structured-data
sidebar_position: 41
---

# `structured-data` attestor

Generic JSON-ingestion attestor: reads a JSON file **the wrapped command produced**, canonicalizes it (RFC 8785 JCS) for a stable digest, selects in-toto subjects with an RFC 9535 JSONPath subset, and emits a signed envelope keyed on those subjects.

It is not a general import for JSON you already hold. It records bytes a command wrote during the run, so the signed claim covers that run and what it wrote, not who originally produced the data. See [What the signature proves](#what-the-signature-proves).

| | |
|---|---|
| Name | `structured-data` |
| Predicate type | `https://aflock.ai/attestations/structured-data/v0.1` |
| Lifecycle | `postproduct` |
| Default binary? | **Yes** |

## What it captures

The `Predicate` struct defines the signed payload:

| JSON field | Go type | Source |
|---|---|---|
| `dataType` | `string` | Recipe-supplied label for the data shape (free-form). |
| `collectedAt` | `time.Time` | UTC timestamp at attestation time. |
| `subjectQuery` | `string` | The JSONPath used to select subjects. |
| `subjectPrefix` | `string` (omitempty) | Optional prefix applied to each subject key. |
| `subjectCount` | `int` | Number of subjects derived from the query. |
| `data` | `json.RawMessage` (omitempty) | The full JCS-canonical bytes — only when `embed-data` is true. |
| `dataDigest` | `string` | SHA-256 (hex) of the JCS-canonical encoding of the data file. |
| `subjectDigests` | `map[string]string` (omitempty) | Per-subject `key → sha256(identity)` map. |
| `sourceFile` | `string` (omitempty) | Product path the bytes were read from. |
| `sourceDigest` | `cryptoutil.DigestSet` (omitempty) | Re-computed digest of the source file (verified against the product digest before reading). |

## When to use

When you have JSON evidence from a source that doesn't have a dedicated attestor (Kratos admin-API responses, Splunk saved-search results, Snyk project exports, custom compliance API outputs) and shipping a bespoke attestor would be overkill. The combination of JCS canonicalization plus JSONPath subject selection lets policy join across attestations on stable identity values rather than file hashes.

Use it to **recapture**: run the command that fetches or produces the JSON under `cilock run`, so the attestation records that run. If the source has a dedicated attestor (for example [`sarif`](./sarif.mdx) or [`sbom`](./sbom.mdx)), prefer that: it understands the format instead of treating it as opaque JSON.

## What the signature proves

- **Proves:** the holder of the signing credential signed cilock's claim that the wrapped command wrote this file, that its JCS-canonical bytes hash to `dataDigest`, and that the selected identity values are exactly the listed subjects. Whether that credential belongs to the person or system that ran the command depends on how you issue it: a shared file key proves less than a keyless CI identity. The source file is re-digested before it is read, so a file swapped mid-run is refused.
- **Does not prove:** that the data is true, complete, or came from the system it claims to describe. The signer is the credential `cilock` signed with, not the upstream API or tool. If the upstream source signs its own output, keep and verify that signature separately; this attestor does not carry it forward.
- **Does not cover** a file that existed before the run. A `--attestor-structured-data-data-file` that is not a product of this run is refused with `configured data-file "<path>" not in product list`. Copying a pre-existing file inside the run makes it a product, but then the attestation records only the copy, not the file's earlier history.

## Flags

Each option is a `cilock run` flag (listed under `cilock run --help-advanced`) and a package-level `With*` ConfigOption for recipes and embedders:

| Flag | Option | Required | Purpose |
|---|---|---|---|
| `--attestor-structured-data-data-file` | `WithDataFile(path)` | No | Product path to attest over. It must be a product of this run. If unset, the first product with a JSON MIME type in sorted path order is picked. |
| `--attestor-structured-data-subject-query` | `WithSubjectQuery(jsonpath)` | **Yes** | RFC 9535 JSONPath expression selecting subject identity values. `Attest` errors if empty. |
| `--attestor-structured-data-subject-prefix` | `WithSubjectPrefix(prefix)` | No | String prepended to each subject key. |
| `--attestor-structured-data-data-type` | `WithDataType(label)` | No | Free-form label written into `dataType`. |
| `--attestor-structured-data-embed-data` | `WithEmbedData(bool)` | No | When true, include the canonical bytes in `predicate.data`. Default false, so only the digest is recorded. |
| `--attestor-structured-data-time-verified` | `WithTimeVerified(bool)` | No | When true, sign as `https://aflock.ai/attestations/structured-data/v0.2`: v0.1 plus a top-level `timeVerified` (the collection time, RFC 3339 to the second). Default false (v0.1, byte for byte as before). |

### Newest record decides (v0.2)

A policy external admits any passing envelope of its predicate type by default, so an older passing record can stand in for a newer failing one about the same subject. A v0.2 envelope carries `timeVerified` beside `predicate`, the field the policy engine's nested mode reads: give the external a `timestampConstraint` (for example `{"notBefore": "<floor>"}`) and only the records at the newest signed `timeVerified` decide. The engine still refuses a `timeVerified` later than the envelope's own RFC3161 time, so a record cannot claim to be newer than its signature.

## Output shape

The fields sit under a top-level `predicate` object:

```json
{
  "predicate": {
    "dataType": "kratos.identities.v1",
    "collectedAt": "2026-05-21T14:02:11Z",
    "subjectQuery": "$.identities[*].id",
    "subjectPrefix": "kratos:identity:",
    "subjectCount": 3,
    "dataDigest": "9f2c…",
    "subjectDigests": {
      "kratos:identity:abc-123": "ba78…",
      "kratos:identity:def-456": "1d44…"
    },
    "sourceFile": "kratos-identities.json",
    "sourceDigest": { "sha256": "…" }
  }
}
```

A Rego rule reads them as `input.predicate.dataDigest`, `input.predicate.subjectDigests`, and so on.

## Gotchas

- **Products only.** `resolveDataFile` looks only at this run's products: an explicit data file that is not one is refused. Without one, the attestor walks products in sorted path order and takes the first JSON product it meets. With several JSON products, name the one you mean.
- **JSON only.** `resolveDataFile` matches products by `strings.Contains(p.MimeType, "json")`. YAML, XML, and plain-text products are not picked up — pre-convert to JSON in the recipe.
- **Subject identity is the path's *value*, not the path.** Subjects are keyed `subjectPrefix + stringifyIdentity(value)` with `digest = sha256(identity-string)`. This matches the convention shared with `prowler`, `aws-config`, `asff`, and `steampipe` so cross-attestation graph joins work.
- **Only scalar matches become subjects.** Strings, JSON numbers (whole numbers render as integers, never scientific notation), and booleans (`"true"`/`"false"`) are kept. Maps, arrays, and nulls are logged at debug and dropped.
- **Subject query is required.** Calling `Attest` without `WithSubjectQuery` errors out — there is no default selector.
- **Source file is re-digested on read.** The attestor recomputes the file digest under the context's hash list and compares it to the product's recorded digest; a mismatch errors with "concurrent write?".
- **Data is not embedded by default.** Without `WithEmbedData(true)`, only `dataDigest` is signed. Verifiers needing the raw values must keep the source file out-of-band or opt in.
- **Each envelope is exported standalone.** `Export()` returns true, so per-recipe envelopes are addressable independently rather than merged into the parent Collection — designed for FedRAMP 20x per-KSI VSA consumption. It follows that a policy step cannot require this type: verify reports `is missing required attestation https://aflock.ai/attestations/structured-data/v0.1`. Require it as an external attestation instead (see [Verifying it](#verifying-it)).

## CLI example

Fetch the data inside the run so the file is one of its products, then select subjects from it. Offline, with a local signing key:

```bash
cilock run --step kratos-identities --offline -k key.pem \
  -a structured-data \
  --attestor-structured-data-subject-query '$.identities[*].id' \
  --attestor-structured-data-subject-prefix 'kratos:identity:' \
  --attestor-structured-data-data-type 'kratos.identities.v1' \
  -o identities.att.json \
  -- sh -c 'curl -fsS "$KRATOS_ADMIN/admin/identities" | jq "{identities: .}" > identities.json'
```

The structured-data envelope is exported on its own, beside the collection, as `identities.att.json-structured-data.json`. Its subjects are `kratos:identity:<id>` for each id the query selects. Drop `--offline` and `-k` to sign keylessly through the platform instead.

This was run with the released cilock 4.6.2: a two-identity file produced two `kratos:identity:` subjects and a `dataDigest` over the canonical bytes, and the same flags pointed at a file created before the run were refused with `configured data-file "identities.json" not in product list`.

## Verifying it

Because the envelope is exported, a policy names it under `externalAttestations`, not under a step's `attestations`. Rego for an external reads the predicate itself, and this attestor's predicate wraps its fields in a `predicate` object, so the field is `input.predicate.dataDigest` here too:

```json
{
  "expires": "2027-01-01T00:00:00Z",
  "publickeys": { "<keyid>": { "keyid": "<keyid>", "key": "<base64 PEM public key>" } },
  "externalAttestations": {
    "kratos-identities": {
      "name": "kratos-identities",
      "predicateType": "https://aflock.ai/attestations/structured-data/v0.1",
      "functionaries": [{ "type": "publickey", "publickeyid": "<keyid>" }],
      "regopolicies": [{ "name": "has-identities", "module": "<base64 rego>" }]
    }
  }
}
```

with a module such as:

```rego
package structured_data

deny[msg] {
  input.predicate.subjectCount < 1
  msg := "no identities attested"
}
```

Pass the exported envelope with `-a` and seed one of its subjects:

```bash
cilock verify -p policy.signed.json -k key.pub \
  -a identities.att.json-structured-data.json \
  -s sha256:<sha256 of abc-123>
```

The subject digest is the SHA-256 of the identity value alone (`abc-123`), without `--attestor-structured-data-subject-prefix`.

`cilock policy validate` warns when a step lists this type, and `cilock verify` adds the same hint to a "missing required attestation" failure.

## See also

- [Catalog row](../reference/attestor-catalog.md)
- [Build a custom CI/lock](../guides/build-a-custom-cilock.md)
- [`sarif`](./sarif.mdx), [`sbom`](./sbom.mdx) — typed equivalents
