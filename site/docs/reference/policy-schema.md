---
title: Policy schema
sidebar_position: 5
---

# Policy schema

A CI/lock policy is a signed DSSE document that declares which attestation collections must appear, which functionaries are trusted to sign each step, and which OPA Rego rules must pass against attestation contents.

> CI/lock's policy format extends the [witness policy schema](https://github.com/in-toto/witness/blob/main/docs/concepts/policy.md): witness-signed policies verify under CI/lock, and CI/lock adds fields witness does not have (`externalAttestations`, `timestampConstraint`, step `threshold` and `about`, `aipolicies`, among others). Source of truth: [`rookery/attestation/policy/`](https://github.com/aflock-ai/rookery/tree/main/attestation/policy). Cilock-specific notes are called out where they exist.

## DSSE wrapper

Policies are JSON documents wrapped in a [DSSE](../concepts/dsse-and-in-toto.md) envelope and signed with `cilock sign`. CI/lock accepts six `payloadType` values:

```
https://aflock.ai/policy/v0.1                  # current canonical
https://witness.testifysec.com/policy/v0.1     # legacy witness alias of v0.1 (still accepted); default for `cilock sign --datatype`
https://aflock.ai/policy/v0.2                  # v0.1 plus a step-level `about` field; strict decoding
https://aflock.ai/policy/v0.3                  # v0.2 plus a step-level `appliesTo` field; strict decoding
https://aflock.ai/policy/v0.4                  # v0.3 plus a step's `waiver` and the policy's `additions`; strict decoding
https://aflock.ai/policy/v0.5                  # v0.4 plus pusher conditions (`appliesTo.pusher`, `unlessPusher`); strict decoding
```

`cilock sign` picks `https://aflock.ai/policy/v0.5` on its own when any step or external declares a pusher condition, `https://aflock.ai/policy/v0.4` when any step declares `waiver` or the policy declares `additions`, `https://aflock.ai/policy/v0.3` when any step declares `appliesTo`, `https://aflock.ai/policy/v0.2` when any step declares `about`, and keeps v0.1 otherwise; naming an older type with `--datatype` for a policy that needs a newer one is refused; witness-signed policies verify under CI/lock unchanged. A v0.2 to v0.5 policy is decoded strictly: an unknown field anywhere is refused, and so is a member of a later version (a v0.4 policy with `unlessPusher` is refused, not read without it). A v0.1 policy ignores unknown fields, so a misspelled key is silently dropped (#13103). The constants live in `rookery/attestation/policy/policy.go` (`PolicyPredicate`, `LegacyPolicyPredicate`) and `about.go` (`PolicyPredicateV02`) and `applies_to.go` (`PolicyPredicateV03`); CI/lock's verifier is `rookery/cilock/internal/policy/validate.go`.

## Top-level `policy` object

| Key | Type | Description |
|---|---|---|
| `description` | string | Plain-language preamble of the policy. Documentation only: verification never reads it. |
| `expires` | string | ISO-8601 timestamp. Evaluation of expired policies always fails. |
| `roots` | object | Trusted X.509 root certificates. Keys are any unique identifier you choose (for example `fulcio-root`), values are a `root` object. Used for X.509 functionaries. |
| `publickeys` | object | Trusted public keys. Keys are the public key's Key ID (sha256 of the key, or KMS reference URI), values are a `publickey` object. |
| `steps` | object | Expected steps that must appear to satisfy the policy. Keys are step names (must match `cilock run --step <name>`), values are a `step` object. |
| `timestampauthorities` | object | Trusted X.509 roots for [RFC 3161](../concepts/timestamping.md) timestamp authorities. Same shape as `roots`. Listing a TSA here decides which timestamps are trusted; it does not make a timestamp mandatory for key-signed evidence. To require one, set `timestampConstraint` on each step. |
| `externalAttestations` | object | Bare-predicate DSSE envelopes verified as first-class policy evidence (SLSA provenance, VSAs, cosign attestations, inclusion-proofs). Keys are local names referenced by `Step.externalFrom`, values are an `externalAttestation` object. See [§externalAttestation](#externalattestation-object). |
| `humanRequest` | object | Optional. One Rego module (`{name, module}`, the same shape as a step's `regopolicies` entry) in package `judge.humanrequest`, declaring what needs a person before an action. Signed with the policy and read only by the platform's human-request evaluator: verification never reads it, so it never admits or refuses evidence. A module in package `judge.humanrequest` or `judge.humanrequest.lib` inside a step or an external attestation is refused at verification; it belongs here. |

## `root` object

| Key | Type | Description |
|---|---|---|
| `certificate` | string | Base64-encoded PEM block of the X.509 root certificate. |
| `intermediates` | array&lt;string&gt; | Base64-encoded PEM blocks of intermediate certificates belonging to `certificate`. |

## `publickey` object

| Key | Type | Description |
|---|---|---|
| `keyid` | string | sha256 of the public key, or a KMS reference URI like `awskms:///arn:aws:kms:...` or `gcpkms://projects/...`. |
| `key` | string | Base64-encoded PEM-formatted public key. May be omitted when `keyid` is a KMS URI and online verification is acceptable. |

## `step` object

| Key | Type | Description |
|---|---|---|
| `name` | string | Step name. Must match a `cilock run --step <name>` invocation that produced an attestation collection. |
| `title` | string | Plain-language name of the step. Documentation only. |
| `description` | string | Plain-language account of what the step's evidence is for. Documentation only; the author's signature covers it with the rules. |
| `functionaries` | array&lt;`functionary`&gt; | Identities trusted to sign attestation collections for this step. |
| `threshold` | integer | How many of the listed functionaries must each sign the same collection envelope, each a different signer. Omitted, `0` and `1` mean any one functionary, which is the behaviour every existing policy has. Set it to the number of functionaries to require all of them, or lower for N of M. A signer fills at most one slot. The same key listed twice, under two key IDs, or inside a certificate and raw, counts once. So do certificates that share an email, DNS name, workflow URI (ignoring the `@ref` part) or subject naming a common name, whatever their keys: keyless signing creates a new key for every signature, so one person signing twice is still one signer. When the step also has a `timestampConstraint`, every counted signature has to meet it with its own timestamp. A value below 0 or above the number of functionaries makes the policy invalid. See [Countersign an attestation](../guides/countersign-an-attestation.md). |
| `attestations` | array&lt;`attestation`&gt; | Attestation types that must appear in the collection to satisfy this step. |
| `artifactsFrom` | array&lt;string&gt; | Names of upstream steps. The materials of this step must match the products of every step listed here — chain-of-custody verification across the supply chain (per-file digest, evaluated independently of Rego). |
| `allowedUntracked` | array&lt;string&gt; | Only meaningful with `artifactsFrom`. Glob patterns (gobwas/glob syntax, `/` separator: `*` and `?` stay within one segment, `**` crosses segments; the literals on either side of `**` never overlap, so `vendor/**/x.go` does not match `vendor/x.go`; a run of three or more `*` is `**`, and `{}` or an empty alternative such as `{,.exe}` matches the empty string; a pattern that does not compile, such as an unclosed `{`, makes the whole policy invalid, never a pattern that matches nothing) for material paths this step may consume without an upstream step having produced them. Patterns match the path exactly as the material attestor recorded it: relative to the working directory in walk mode, absolute in trace mode. The path is lexically cleaned first. Empty means strict: every material must be an upstream product or material with a matching digest. `cilock verify` (`--policy-hardening=enforce`, the default) and the Judge platform enforce this through `policy.EnforcedHardening()`. An embedder that never calls `policy.SetHardening` only logs a warning. A pattern never excuses a digest mismatch on a path the upstream step did produce. Every entry is a hole in the chain of custody, so keep the list narrow. |
| `requiredArtifacts` | array&lt;string&gt; | Only valid with `artifactsFrom`. Glob patterns (gobwas/glob, `/` separator). Each must match a material path that an accepted `artifactsFrom` step also recorded, so its digest was compared. Without it, `artifactsFrom` is satisfied by any one shared path, such as a system library. Use it to pin the artifact the step exists to consume, e.g. `/tmp/build/cilock{,.exe}` for a signing step. Record that artifact under the upstream path with `--attestor-material-bind RECORDED_PATH=FILE`. An absent match fails closed. |
| `attestationsFrom` | array&lt;string&gt; | Names of other steps whose collected attestations are lifted into this step's Rego evaluation context as `input.steps.<step>.collections[]` (see [Rego input](#what-input-looks-like)). Use when a step's Rego rule must reference data produced by a sibling step (e.g. a release-gate rule that reads the SBOM emitted in the `scan` step). |
| `externalFrom` | array&lt;string&gt; | Names of bare-predicate envelopes declared in the top-level `externalAttestations` map. Each referenced predicate is lifted into the step's Rego context as `input.external.<name>`. Use when a policy must reference DSSE envelopes whose predicate is *not* wrapped in a CI/lock `Collection` — SLSA provenance, VSAs, cosign attestations, inclusion-proofs (the inclusion-proof attestor is a bare predicate and **must** be wired this way, not via `step.attestations`). |
| `timestampConstraint` | object | Time requirement on the step's evidence, judged against the RFC 3161 TSA time verified on a signature that matched one of the step's functionaries, never a time the signer wrote into its payload. `notBefore` and `notAfter` (RFC 3339 instants) bound the earliest such time; `maxAge` (a Go duration such as `168h`) rejects evidence whose TSA time is older than that at verification. **These bounds judge the TSA time, not the signing time.** A token proves the signature existed by that time, and it sits outside the signed bytes, so anyone holding an old envelope can swap in a fresh token from a TSA the policy trusts and pass `maxAge` (and `notBefore`) with old evidence. For a `publickey` (raw or KMS) signer nothing bounds the signing time from below; a long-lived certificate allows a fresh token anywhere in its validity. A keyless certificate, valid for minutes, is the practical lower bound. The embedder-level hardening flag `EnforceTimestampSignerFreshness` (off by default, not yet in `policy.EnforcedHardening()`) closes this for `maxAge` and `notBefore`: every signer those bounds count must be a certificate whose `NotBefore` is within `maxAge` plus 5 minutes of verification and no earlier than `notBefore`, and a `publickey` signer is refused (so with the flag on, the `notBefore: 1970-01-01` idiom below refuses `publickey` signers too). The certificate's `NotBefore` is a real lower bound only when each signature has its own key, as with keyless signing. The certificate travels outside the signed bytes as well, so for a CA that re-issues certificates over the same key, a newer certificate can be put on an old signature, and the bound is only as good as that CA's key-reuse policy. Policy load logs a warning for a step that sets `maxAge` and trusts a `publickey` functionary. A collection with no verified TSA time fails any constraint that is set. For a deadline *between* two steps (evidence B signed within N days of evidence A), compare `tsaTime` values in Rego instead; see "Verified signing times" below. **Without this key, a step does not require a timestamp.** A collection signed by a `publickey` functionary with no timestamp at all passes, even when the policy lists `timestampauthorities`. To require a verified timestamp, set `timestampConstraint` on every step: `maxAge` requires one and bounds its age; `notBefore` set to an early instant such as `"1970-01-01T00:00:00Z"` requires one with no age limit. See [Requiring a timestamp](../concepts/timestamping.md#requiring-a-timestamp). |
| `about` | string | `source` is the only value. Grants the step reach and is never a requirement: the step may also accept evidence about the commit the verified artifact was built from, and keeps every witness it accepts without it. Needs policy type v0.2 or later. Today it admits exactly what the step admits without it, so seed the commit yourself (`cilock verify -s sha1:<commit>`). |
| `appliesTo` | object | `{ "class": "<review class>" }`. The step is required only when the change under verification touches that class of a class map; a step that does not apply is not evaluated and does not count against the policy. Needs policy type v0.3. Policy type v0.5 adds `pusher`: `{ "pusher": "<push signer>" }` makes the step required only for a push signed by exactly that identity, and with both `class` and `pusher` the step applies only when both hold. See [Pusher conditions](#pusher-conditions). |
| `unlessPusher` | string | The step is skipped for a push signed by exactly this identity and required for every other push. Needs policy type v0.5. See [Pusher conditions](#pusher-conditions). |
| `optional` | bool | Never required. The step's passed collections are evidence an external can read through its `attestationsFrom`; the step's absence or failure does not fail the policy. |

## `functionary` object

| Key | Type | Description |
|---|---|---|
| `type` | string | `"root"` or `"publickey"`. |
| `certConstraint` | `certConstraint` object | Constraints on the signer's X.509 certificate. Only valid when `type = "root"`. |
| `publickeyid` | string | Key ID of a trusted public key (must appear in policy `publickeys`). Only valid when `type = "publickey"`. |

## `certConstraint` object

A certificate passes only if it satisfies every constraint in the object; a failed one rejects it (`attestation/policy/constraints.go`, `CertConstraint.Check`). `*` anywhere in a list allows any value for that attribute.

| Key | Type | Description |
|---|---|---|
| `commonname` | string | Required Common Name on the cert subject. |
| `dnsnames` | array&lt;string&gt; | Required DNS SANs. |
| `emails` | array&lt;string&gt; | Required email SANs. |
| `organizations` | array&lt;string&gt; | Required Organization fields on the subject. |
| `uris` | array&lt;string&gt; | Required URI SANs, including SPIFFE IDs. An entry with a glob character is matched as a glob, ignoring case. When the pattern contains `@`, as a workflow identity such as `https://github.com/<owner>/<repo>/.github/workflows/*@refs/heads/main` does, `*` and `?` do not match `@` (write `**` to cross it), and only the part before the first `@` ignores case, so the git ref after it (which may itself contain `@`) is matched exactly: that pattern refuses `…@refs/heads/evil@refs/heads/main` and `…@refs/heads/MAIN`. A pattern with no `@` that ends a workflow file in `*`, such as `…/workflows/release.yml*`, also matches `release.yml-other.yml@…`; cilock warns about it when the policy loads and suggests an explicit ref (`…/workflows/release.yml@refs/heads/main`) or `…/workflows/release.yml@*`. |
| `roots` | array&lt;string&gt; | Trust roots (Key IDs from policy `roots`) the cert must chain to. |
| `extensions` | object | Fulcio certificate extensions to match, keyed by the Go field names of Fulcio's `certificate.Extensions` (`Issuer`, `SourceRepositoryURI`, `BuildSignerURI`, …). Values support glob patterns, matched case-sensitively; when a pattern contains `@`, `*` and `?` do not match `@` (write `**` to cross it), so `https://github.com/<owner>/*/.github/workflows/release.yml@refs/heads/main` refuses a branch named `p/.github/workflows/release.yml@refs/heads/main`. Key matching ignores case but not underscores. |
| `requiredpolicyoids` | array&lt;string&gt; | certificatePolicies OIDs (dotted decimal) the leaf must carry; every listed OID must be present. |
| `minassurancelevel` | string | Minimum authenticator assurance level (`aal1`, `aal2`, `aal3`) the platform Fulcio recorded in the certificate. |

### Wildcard constraint (allow any cert from a trusted root)

```json
{
  "commonname": "*",
  "dnsnames": ["*"],
  "emails": ["*"],
  "organizations": ["*"],
  "uris": ["*"],
  "roots": ["*"]
}
```

### SPIFFE ID constraint

```json
{
  "commonname": "*",
  "dnsnames": ["*"],
  "emails": ["*"],
  "organizations": ["*"],
  "uris": ["spiffe://example.com/step1"],
  "roots": ["*"]
}
```

## `attestation` object

| Key | Type | Description |
|---|---|---|
| `type` | string | Attestation predicate type URL. Cilock-native types use `https://aflock.ai/attestations/<name>/v0.1`; legacy witness types `https://witness.dev/attestations/<name>/v0.1` are also accepted via aliases. SBOM attestations use the native CycloneDX (`https://cyclonedx.org/bom`) or SPDX (`https://spdx.dev/Document`) URI. See [attestor catalog](./attestor-catalog.md). |
| `regopolicies` | array&lt;`regopolicy`&gt; | OPA Rego policies that will be run against the attestation. **All must pass.** |
| `aipolicies` | array&lt;`aipolicy`&gt; | AI-evaluated policies that will be run against the attestation predicate. In the generative form, each policy sends the predicate body to the AI server a library caller configures with `WithAiServerURL` (the `cilock` CLI has no flag for it, so under the CLI every `aipolicy` fails closed) and expects `\{"status":"PASS","reason":"..."\}` back; in the typed `decision` form the model answers a constrained question and the policy derives the verdict. **All must return `PASS`.** Names must be unique within this attestation. See [§aipolicy](#aipolicy-object). |

## `externalAttestation` object

A bare-predicate DSSE envelope (not wrapped in a `Collection`) that the policy treats as first-class evidence. Used for SLSA provenance, VSAs, cosign attestations, and the inclusion-proof attestor — anything whose envelope payload is a single in-toto Statement whose `predicate` is the attestation body itself, with no surrounding `Collection`.

| Key | Type | Description |
|---|---|---|
| `name` | string | Local name; the same string used in any `Step.externalFrom` referencing this envelope. Surfaces as `input.external.<name>` to Rego policies. |
| `predicateType` | string | Statement `predicateType` URI to match — e.g. `https://slsa.dev/provenance/v1`, `https://in-toto.io/attestation/vsa/v1`, `https://aflock.ai/attestations/inclusion-proof/v0.1`. |
| `functionaries` | array&lt;`functionary`&gt; | Identities trusted to sign this envelope. Same shape as a step's functionaries — public-key or X.509 with cert constraints. |
| `regopolicies` | array&lt;`regopolicy`&gt; | Rego policies evaluated against the bare predicate body (the Rego `input` *is* the predicate itself, not the surrounding Statement). |
| `aipolicies` | array&lt;`aipolicy`&gt; | AI policies evaluated against the bare predicate. |
| `admitFailedVerdicts` | bool | Default `false`. A verification summary (SLSA VSA `https://slsa.dev/verification_summary/*` or Pushgate `https://pushgate.dev/verification_summary/*`) whose signed `verificationResult` is not exactly `PASSED` is refused before this external's `regopolicies` and `aipolicies` run, even when an allowed functionary signed it: `cilock verify` signs a FAILED summary too. Set `true` only when this external's Rego is written to judge a failed result. Since v4.11.0; see [Changes in v4.11.0](#changes-in-v4110). |
| `required` | bool | When `true` (default), verification fails if no matching envelope is supplied. When `false`, absence is tolerated and the named predicate is simply absent from `input.external`. Use `false` for optional evidence (e.g. an inclusion-proof that's only emitted on demand). |
| `commitSubject` | string | Optional. The exact subject-name prefix that names a commit for **this** external, e.g. `https://pushgate.dev/v0.1/commithash:` for a Pushgate VSA. SHA-1 subjects are refused as match keys by default (they are not collision-resistant). Setting this lets one signed subject spelled exactly `<commitSubject><40-hex sha>`, with a `sha1` digest of that same value, match a requested commit (`cilock verify --subjects sha1:<sha>`), and under commit binding (`--commit <sha>`) binds the envelope to that commit. The prefix is compared case-exact; only the hex digest is case-folded; the null object id never matches. It applies to this external only (a second external of the same `predicateType` without it gets no SHA-1 match) and never to an attestation collection. Accepted shape: printable ASCII with no whitespace, at most 256 bytes, an absolute URL with a lower-case scheme and a host, ending in `/commithash:`. |
| `childPolicyDigest` | string | sha256 of the child policy payload. Only a verification summary produced by that policy can decide this external. |
| `timestampConstraint` | object | Time window (`notBefore`, `notAfter`, `maxAge`) on the time the TSA recorded for the envelope's signature (proof the signature existed by then, not the moment it was made). The latest admitted envelope decides, so an older passing record cannot stand in for a newer failing one. Same shape as a step's. |
| `signerInput` | bool | When `true`, the Rego `input` is `{attestation, signers}`: the bare predicate plus the verified facts (emails, URIs, assurance level) of each functionary-matched signer. Needed by `attestationsFrom`, `signersFrom` and `related`. |
| `mergeBase` | bool | When `true` the external's Rego reads the verifier's merge base of the commit under evaluation and the target branch as `input.mergeBase.commit`. Needs `signerInput` and a Rego; a verify without the answer is refused. |
| `diffIdentity` | bool | When `true` a review of an earlier commit the verifier lists may stand for the commit under evaluation: the engine also binds a candidate whose commit subject names a listed commit, and hands the Rego `input.diffIdentity`: `algo` (string, `pdi/1`), `repository` (string, host/owner/name as the verifier names it, or null), `head` (the commit under evaluation) and `bound` (the listed commit this candidate is bound to, or null for a candidate about the commit itself). `head` and `bound` are `{commit, identity, mergeBase, pushers}`: strings, an identity or merge base that could not be read is null, and `pushers` is a list of verified identity strings with `input.mergeBase.commit` set to the bound commit's merge base. The engine compares nothing; the Rego decides. Needs `commitSubject`, `signerInput` and `mergeBase`. Without the verifier's facts only the commit itself binds. |
| `attestationsFrom` | array&lt;string&gt; | Step names whose passed collections' attestations this external's Rego reads as `input.steps.<step>.collections`. Needs `signerInput`; the external is decided after the steps. |
| `signersFrom` | array&lt;string&gt; | Step names whose passed collections' verified signers this external's Rego reads as `input.stepSigners.<step>`. Needs `signerInput`; the external is decided after the steps. |
| `subjectFrom` | object | Keys the external by a sha256 that each passed collection of a step recorded: `{step, attestation, path, collection, product}` name the step, the attestor type, the dotted path of the digest in its predicate, the build collection that must have produced it, and the product path it must be recorded under. A collection with no admitting build is rejected. An optional `servedMain` `{attestation, path}` names where the collection records its main commit; the verifier's answer reaches the Rego as `input.servedMain`. |
| `related` | object | `{paths, subjectPrefix}`. Hands the Rego the other functionary-signed statements of this type whose subject is `subjectPrefix` plus the key (the values at `paths` in the candidate's predicate, joined by `/`). Each must carry a signed RFC 3339 `predicate.timeVerified`. The Rego reads them as `input.related`, oldest first, and the candidate's own position as `input.self`. Needs `signerInput`; a search that fails refuses the candidate. |
| `appliesTo` | object | `{ "pusher": "<push signer>" }`. The external applies only to a push signed by exactly that identity; for any other push it is removed, neither passed nor failed. Needs policy type v0.5. See [Pusher conditions](#pusher-conditions). |
| `unlessPusher` | string | The external is removed for a push signed by exactly this identity; `required` then means required for every other push. Needs policy type v0.5. |
| `peers` | bool | When `true`, hands the Rego every other candidate of this external that the engine admits for the same verify (same search, subject, commit binding, functionary and time window), as `input.peers`, oldest first by signed `timeVerified` then statement digest. Each entry is `{predicate, timeVerified, statementDigest, signers}`, `signers` in `input.signers`' shape; a peer its own Rego refuses is still a peer. The candidate's own position is `input.self`. Needs `signerInput` and `timestampConstraint` or `childPolicyDigest`. |

A policy may have **no steps** when at least one external attestation is required: the external is then the whole gate (for example, admitting a commit on its Pushgate VSA). A policy with no steps and only optional externals is refused by `cilock policy validate` and fails verification, because it would verify nothing.

When a required external is not found, or every candidate is refused, the error names the predicate type, the searched subjects as `algorithm:value` (the algorithm inferred from the digest's length), how many candidates the search returned, and, for up to five refused candidates, their subjects and the reason each was refused. A candidate refused only because its matching subject is SHA-1 says so and names the `commitSubject` value that would admit it.

## `regopolicy` object

| Key | Type | Description |
|---|---|---|
| `name` | string | Name of the rego policy. Reported on failure. |
| `module` | string | Base64-encoded Rego module. |

The Rego module must export a `deny` rule. `deny` should be a string or array of strings, populated only when the policy fails. Anything else the module outputs is ignored. Modules are parsed as Rego v0 by default; add `import rego.v1` at the top of a module that uses the `if`, `contains` or `in` keywords.

**Deny-only.** The verifier queries `deny` and nothing else. A collection passes when no module denies it. An `allow` rule is never queried, so `default allow := false` over an empty `deny` passes everything. To gate on an `allow`-style condition, make `deny` depend on it:

```rego
package example.gate

import rego.v1

default allow := false

allow if input.verificationResult == "PASSED"

deny contains "verification did not pass" if not allow
```

A module that defines `allow` when no `deny` rule reaches it, directly or through helper rules, is refused at `cilock policy validate` and at verification.

### What `input` looks like

`input` is the attestor's own JSON: the predicate body the attestor registered, marshaled as-is. For a step with neither `attestationsFrom` nor `externalFrom` there is no wrapper of any kind, so a command-run policy reads `input.cmd` and `input.exitcode` at the top level:

```rego
package commandrun.exitcode

deny[msg] {
    input.exitcode != 0
    msg := sprintf("build exited with status %d", [input.exitcode])
}
```

As soon as a step lists anything in `attestationsFrom` or `externalFrom`, the verifier re-shapes `input` for every Rego policy on that step into these keys:

| Key | Contents |
|---|---|
| `input.attestation` | The step's own attestor JSON: the object that was the whole `input` in the plain shape. |
| `input.steps.<step>.collections` | One entry per passed collection of each step in `attestationsFrom`: `{reference, name, attestations}` with `attestations` keyed by predicate type URI. Ordered by collection reference, so a rule sees every passed collection and its order does not depend on which source answered first. Read this. |
| `input.steps.<step>.<predicateType>` | **Deprecated.** The attestor of that type from the first collection in `collections` order only. Kept so existing policies keep verifying; the verifier logs a deprecation warning per module that reads it. A rule that must hold for every run of a step cannot be written against this key. |
| `input.external.<name>` | The predicate body of each envelope in `externalFrom` that passed. An external that was skipped or never supplied is absent, so `not input.external.<name>` fires. |
| `input.collection.tsaTime` | The verified signing time of the collection being evaluated. See "Verified signing times" below. Absent when that collection has no verified TSA time. |

The switch is keyed on the step *declaring* the lists, not on the referenced data being present: a dependency that has not verified yet still produces the wrapped shape, with an empty `input.steps`. A top-level path such as `input.exitcode` is undefined under the wrapped shape, so a module written for the plain shape stops matching the moment its step gains an `attestationsFrom` entry, and the verifier refuses the collection rather than let the silent deny pass it (see "Missing fields" below). Move its reads under `input.attestation`. The verifier logs a warning whenever the wrapped shape is active.

```rego
package deploy.provenance

# The deploy step's own command-run attestation moved under input.attestation.
deny[msg] {
    input.attestation.exitcode != 0
    msg := sprintf("deploy exited with status %d", [input.attestation.exitcode])
}

# Steps named in attestationsFrom: input.steps.<step>.collections[] (preferred) or the
# deprecated input.steps.<step>.<predicateType> (first passed collection only).
deny[msg] {
    c := input.steps.build.collections[_]
    c.attestations["https://aflock.ai/attestations/command-run/v0.2"].exitcode != 0
    msg := sprintf("build collection %v exited non-zero", [c.reference])
}

deny[msg] {
    build := input.steps.build["https://aflock.ai/attestations/command-run/v0.2"]
    build.cmd[0] != "go"
    msg := sprintf("build step ran %v, expected a go build", [build.cmd])
}

deny[msg] {
    not input.steps.build["https://aflock.ai/attestations/command-run/v0.2"]
    msg := "build step provided no command-run attestation"
}

# Envelopes named in externalFrom: input.external.<name>, absent when not supplied.
deny[msg] {
    not input.external.releaseApproval.approved
    msg := "release approval missing or not granted"
}
```

Both modules above are extracted from this page and run through the real verifier by `attestation/policy/rego_input_shape_doc_test.go`, so they cannot drift from what `cilock verify` actually passes in.

**What `input` is.** With no `attestationsFrom`/`externalFrom` on the step, `input` is the JSON of the registered attestor struct, the same bytes signed inside the collection. For most attestors that puts the predicate's fields at the top level: `input.exitcode` (command-run), `input.commithash` (git), `input.findings` (secretscan). Four attestors register a struct that wraps the predicate in a `predicate` field, so their fields are one level down: `test-results`, `steampipe`, `scubagoggles`, and `structured-data` are read as `input.predicate.<field>`, for example `input.predicate.summary.failed`, not `input.summary.failed`. Rego treats an undefined path in a `deny` body as "this rule does not fire", so the verifier refuses an admit that rests on such a read (see "Missing fields" below); a flat read against a wrapped attestor is refused, not passed. Check the shape with `cilock tools show <name>` (the attestor page states it under "Rego input shape") or by base64-decoding the attestation in a real collection; `cilock policy validate` warns when a module bound to `test-results/v0.1` reads a top-level predicate field.

### Verified signing times

Every time inside an attestation (`starttime`, `endtime`, a scanner's `endTimeUtc`) was written by the signer and proves nothing about when the evidence existed. The time the verifier does trust is the RFC 3161 timestamp on the envelope's signature. Rego sees it under the wrapped shape as `tsaTime`, in two places:

| Path | Whose time |
|---|---|
| `input.collection.tsaTime` | The collection this policy is evaluating. |
| `input.steps.<step>.collections[].tsaTime` | Each passed collection of a step in `attestationsFrom`. |

The value is Unix nanoseconds, a number, so two of them subtract directly. It is the earliest timestamp that verified against the policy's timestamp authorities, taken only from signatures whose verifier matched a functionary of that collection's step: the same time `timestampConstraint` checks. Nothing in the payload can supply it, because the signer's attestor JSON sits under `input.attestation` and `collections[].attestations`, never beside `tsaTime`.

When a collection has no such timestamp the key is absent. A `deny` that reads it is then refused under "Missing fields" below, so a missing time never reads as zero and never passes a deadline.

The plain (unwrapped) shape has no `tsaTime`: there the whole `input` is the signer's JSON. A step that needs its own time without depending on another step uses `timestampConstraint`.

This is how a deadline between two events is written. The example requires every evaluation to be signed within 7 days of each scan the `evaluate` step reads through `attestationsFrom: ["scan"]`:

```rego
package ver.evaluation_deadline

import rego.v1

seven_days_ns := ((7 * 24) * 3600) * 1000000000

deny contains msg if {
	some scan in input.steps.scan.collections
	delay := input.collection.tsaTime - scan.tsaTime
	delay > seven_days_ns
	msg := sprintf("evaluation signed %v ns after scan %v, over the 7-day deadline", [delay, scan.reference])
}
```

`attestation/policy/tsa_time_rego_test.go` runs this module through `Policy.Verify`: 6 days and exactly 7 days pass, 7 days plus one second fails, and a missing time on either side fails.

A timestamp shows that the signature existed by that time; it does not show when the underlying event happened. A deadline checked on `tsaTime` holds for the real events only if signing follows the event within a known bound, so leave that bound as margin in the rule.

### Missing fields

A `deny` rule whose body reads a field the attestation does not carry is undefined, so it never fires, and a deny-only engine would read that silence as a pass. The verifier does not. When no module denies, it checks the input paths the admit depended on, and it refuses the collection with an error naming the path if any is missing:

- every input path a `deny` body reads in a comparison, call, or assignment, for example `input.reftype != "tag"` or `some f in input.findings` (an empty list is fine, a missing one is not), including the body of an `else` branch when that branch ran (every earlier body was undefined);
- every negation `cilock policy validate` reports as never firing on a missing field, for example `not startswith(input.reftype, "tag")`, including one in a helper rule that `deny` reaches.

A read under `with input as ...` is checked on the input that expression sees, not the attestation's own.

These spellings handle a missing field on purpose and are not refused:

| You mean | Write |
|---|---|
| Treat a missing field as a value | `object.get(input, "reftype", "")` |
| Deny when a field is missing | `not input.reftype` |
| Deny only when a field is present | `input.reftype` alone as the first condition, then read it |
| Tell input shapes apart | Read the optional field in a helper rule, and have `deny` read the helper |

There is no setting that turns this off.

### Comparisons across types

Rego orders values of different types by type (null, boolean, number, string, array, object, set) instead of failing, so `input.critical > 0` is false when `critical` is `null` or `false`, and `input.approvals < 2` is false when `approvals` is the string `"1"`. The deny does not fire and the collection passes. A library embedder can opt in to refusing that admit with `policy.HardeningOptions.EnforceRegoComparableTypes`: when no module denies, the verifier evaluates the deny rules again and watches every `<`, `<=`, `>` or `>=` they run, however it is written (an infix operator, `lt(a, b, out)`, inside a comprehension, an `every`, a `some ... in` domain, a helper or a function), and refuses the collection when one compared two values of different types, with an error naming the comparison's source line and both values. Convert the value (`to_number(input.approvals) < 2`) or check its type first (`is_number(input.critical)`) and the check passes. Equality is not checked, and a comparison the evaluation never reached is not judged. The flag is off in `cilock verify` and the Judge platform until a replay of past verifications shows what it would refuse.

## `aipolicy` object

An `aipolicy` has two mutually exclusive forms. **Exactly one of `prompt` or `decision` must be set** — both, or neither, is a policy error and verification refuses before any request leaves the process.

| Key | Type | Description |
|---|---|---|
| `name` | string | Human-readable name; reported on failure. Must be non-empty and **unique within an `attestation`** — it is the question id when several questions go to the model in one request. |
| `model` | string | AI model name to evaluate against. Required; there is no default. Pinned for every backend: the response must name this exact model as the one that answered (the generative backend reads `model` from the `/api/generate` response), and a different or missing model refuses evaluation with `ErrAIEvaluationRefused` (`model_mismatch`), never a PASS or FAIL. |
| `prompt` | string | **Generative form.** Free text sent to the AI model along with the predicate body. The AI is required to reply with a JSON object `\{"status":"PASS\|FAIL","reason":"..."\}`. Mutually exclusive with `decision`. |
| `decision` | `decision` | **Typed form.** The model answers a constrained question; the POLICY decides PASS/FAIL from the answer. Mutually exclusive with `prompt`. See [§decision](#decision-object). |

Library callers configure the endpoint with `WithAiServerURL` and select the typed Jev backend with `WithAiProvider(NewJevProvider(apiKey))`. Credentials are operator configuration, never policy fields. The default provider remains the legacy generative backend. This library API does not enable AI policies in Pushgate or introduce a CLI flag.

The Jev backend sends all questions with the same projected state and pinned model in one request to `/v1/systemone`. It requires an exact version such as `jev-1.13.0`; a different resolved response model refuses evaluation. Remote endpoints require HTTPS; HTTP is allowed only for numeric loopback addresses. Redirects and retries are disabled. Each request has a one-second timeout within a two-second batch budget, also bounded by the caller's context. Input encoding is limited to 8 MiB, requests and responses to 1 MiB, and each batch to 128 questions. Oversized evidence is refused, never silently truncated.

A well-formed answer is evaluated against the signed assertions locally. Provider errors, malformed answers, and `max_tokens_exceeded` produce `ErrAIEvaluationRefused`, not a negative finding or a completed PASS/FAIL verdict. Author-written instructions are supported; presets are optional. Authors must still qualify their questions against representative positive, negative, and adversarial evidence before relying on them.

### Generative example

```json
{
  "name": "no-secrets-in-diff",
  "model": "llama3",
  "prompt": "Does this diff introduce a hardcoded credential? Return PASS if it does not."
}
```

## `decision` object

The generative form asks the model to be the judge: it returns the verdict, and the policy takes its word for it. The typed form splits those jobs. The model answers a **constrained question** — a probability, a choice from a fixed list, an ordinal score — and the **policy** turns that answer into PASS/FAIL using assertions written into the signed policy. What the gate accepts is therefore readable from the policy alone.

Exactly one of `yesNo`, `choice` or `score` must be set.

| Key | Type | Description |
|---|---|---|
| `state` | `regopolicy` | Optional Rego projection selecting the part of the attestor the question is about. For Jev, the module must define `state` in its declared package (`data.<package>.state`); the result must be a string, object, or array. Undefined or null results refuse evaluation. Network and nondeterministic builtins are unavailable. Omitted means the whole attestor is the question's state. |
| `yesNo` | `yesNo` | A boolean question scored as a probability. |
| `choice` | `choice` | A single selection from a fixed set of named options. |
| `score` | `score` | An ordinal score over a fixed ladder of levels. |

### `yesNo`

| Key | Type | Description |
|---|---|---|
| `instructions` | string | The yes/no question put to the model. |
| `criteria` | map&lt;string,string&gt; | Named clarifications the model must weigh. Jev requires exactly `true` and `false`, each with a nonblank description. Jev yes/no answers have no confidence field; `minConfidence` is invalid for this type. |
| `minProbability` | number | The probability of "yes" must be at least this, in `[0,1]`. |
| `maxProbability` | number | The probability of "yes" must be at most this, in `[0,1]`. `0` asserts impossibility. |

### `choice`

| Key | Type | Description |
|---|---|---|
| `instructions` | string | The question put to the model. |
| `options` | map&lt;string,string&gt; | The selectable options as `id` → description. Must be non-empty; the model answers with one `id`. |
| `allow` | array&lt;string&gt; | Option ids that PASS. Every entry must be a key of `options`. |
| `deny` | array&lt;string&gt; | Option ids that FAIL. Every entry must be a key of `options`. |
| `minConfidence` | number | The chosen option's confidence must be at least this, in `[0,1]`. |

### `score`

| Key | Type | Description |
|---|---|---|
| `instructions` | string | The question put to the model. |
| `levels` | array&lt;string&gt; | The ordered ladder of levels, lowest first. Must be non-empty. Jev requires at least two nonblank levels and returns a probability-weighted index, which can be fractional. |
| `minScore` | number | The score must be at least this. Within `[0, len(levels)-1]`. |
| `maxScore` | number | The score must be at most this. Within `[0, len(levels)-1]`. |

### Decision example

```json
{
  "name": "tamper-risk",
  "model": "jev-1.13.0",
  "decision": {
    "yesNo": {
      "instructions": "Does this command-run attestation show the build step executing a command it did not declare?",
      "criteria": {
        "true": "a process in the trace whose argv is absent from the declared step command",
        "false": "every observed process is explained by the declared step command"
      },
      "maxProbability": 0.05
    }
  }
}
```

And with a choice:

```json
{
  "name": "change-risk-tier",
  "model": "jev-1.13.0",
  "decision": {
    "choice": {
      "instructions": "Classify the risk of this diff.",
      "options": {
        "routine": "docs, tests, comments",
        "behavioural": "changes runtime behaviour",
        "security": "touches auth, crypto, or a trust boundary"
      },
      "deny": ["security"],
      "minConfidence": 0.7
    }
  }
}
```

### Rules the verifier enforces

Every rule below fails **closed**, and all of them are checked before any AI request is made.

1. Exactly one of `prompt` / `decision`.
2. Exactly one of `decision.yesNo` / `.choice` / `.score`.
3. `model` is required.
4. Every decision kind sets **at least one assertion** (`minProbability`/`maxProbability`, `allow`/`deny`/`minConfidence`, `minScore`/`maxScore`). A decision that asserts nothing about the answer would pass whatever the model said — an unasserted gate reads as coverage while providing none.
5. `choice.options` and `score.levels` are non-empty.
6. Every `choice.allow` / `choice.deny` entry is a key of `choice.options`. An assertion naming an option the model can never return never fires.
7. Probabilities and confidences are in `[0,1]`; `minProbability <= maxProbability`; `minScore <= maxScore`; score bounds within `[0, len(levels)-1]`.
8. `name` is non-empty and unique within its `attestation`.

:::caution Decision policies are not evaluated yet
The typed shape is accepted, validated and signed. The `cilock` CLI configures no decision provider, so with the CLI a policy carrying `decision` is **refused** at verification time with `no provider configured for decision policies` — it is never silently treated as a pass. Only the generative `prompt` form is evaluated by the shipped Ollama-compatible provider, and only for a library caller that sets `WithAiServerURL`; the CLI sets no server URL, so it refuses that form too.
:::

## Pusher conditions

A policy of type `https://aflock.ai/policy/v0.5` can make a step or an external depend on who pushed the change. The
use it was built for is a builder: a service that regenerates generated files and pushes a fix-up commit. A fix-up has
no code review, so the release that admits it must say "the review, unless the builder pushed; the fix-up step, only
when it did":

```json
{
  "steps": {
    "tests":           { "name": "tests", "unlessPusher": "spiffe://platform.example.com/tenant/<t>/agent/<builder>", "...": "..." },
    "generated-fixup": { "name": "generated-fixup", "appliesTo": { "pusher": "spiffe://platform.example.com/tenant/<t>/agent/<builder>" }, "...": "..." }
  },
  "externalAttestations": {
    "code-review": { "name": "code-review", "unlessPusher": "spiffe://platform.example.com/tenant/<t>/agent/<builder>", "...": "..." }
  }
}
```

- **Who the pusher is.** The verified signer of the push: the URI SAN of an agent's push certificate, or a person's
  email, as the gate that verified the push certificate reports it. The verifier takes it from the change it is given
  (Go: `policy.WithChange`, `ChangeContext.Pusher`), never from the evidence or from a Rego input. On Pushgate the
  platform fills it from the push certificate Pushgate verified.
- **Exact match.** The value is compared byte for byte. There are no patterns: a value with `*`, `?`, `[`, `]`, `{`
  or `}` is refused, as is an empty value, one over 512 bytes, or one with whitespace or a control character.
- **Removed, not failed.** A step or external that does not apply to the pusher is removed before any evidence is read.
  It is not in the results and does not count against the policy.
- **No pusher, no verdict.** A policy with a pusher condition is refused (`pusher-needs-change`) when the verifier
  has no pusher. `cilock verify` has none, so it refuses such a policy; verify it on the platform, or build the
  change yourself in Go.

The policy is refused before any evidence is read when:

| Reason | When |
|---|---|
| `pusher-needs-policy-v0.5` | a pusher condition in a policy of an older type |
| `pusher-condition-invalid` | a value fails the shape above, or an external's `appliesTo` names no pusher |
| `pusher-condition-conflict` | one step or external declares both `appliesTo.pusher` and `unlessPusher` |
| `pusher-steps-vacuous` | for some pusher (each one the policy names, and any other), no required step without a class condition and no required external applies, so that pusher would pass on no evidence |
| `pusher-condition-referenced` | a step or external reads (`attestationsFrom`, `artifactsFrom`, `externalFrom`, `signersFrom`, `subjectFrom`) one whose pusher condition is not its own |
| `pusher-needs-change` | the verify was given no pusher |

## Verification process

`cilock verify` runs the following checks in order, all must pass:

1. **Verify signatures** on each collection against `policy.publickeys` and `policy.roots`. Anything failing signature verification is dropped. Same check runs against `externalAttestations` envelopes.
2. **Map signers to functionaries:** each collection's signer must satisfy a functionary entry for the step. Same for each external envelope's functionaries. A step with `threshold` above 1 needs that many functionaries matched to distinct signing keys in the same envelope; otherwise the collection is rejected with the functionaries no signature satisfied.
3. **Verify timestamps** (if present) against `policy.timestampauthorities`. The signing certificate must have been valid at the timestamped time.
4. **Verify materials/products consistency:** the materials of each step must match the products of any step in `artifactsFrom`. (Per-file digest match, independent of Rego.) Under enforcement, a material that no `artifactsFrom` step produced must match an `allowedUntracked` glob.
5. **Lift cross-step + external evidence into Rego context.** For a step with neither `attestationsFrom` nor `externalFrom`, each Rego policy's `input` is the attestor it is attached to, unwrapped. For a step that declares either list, `input` becomes:
   - `input.attestation`: the step's own attestor (the one the policy is attached to), as a single object.
   - `input.steps.<step>.collections[]`: every passed collection of each step named in `attestationsFrom` (the deprecated `input.steps.<step>.<predicateType>` holds the first collection only).
   - `input.external.<name>`: the predicate body of each envelope named in `externalFrom` (not the surrounding Statement); absent when the envelope was skipped or missing.

   See [What `input` looks like](#what-input-looks-like) for both shapes with runnable examples.
6. **Evaluate every embedded Rego policy** against its target. All `deny` rules must be empty.
7. **Evaluate every embedded AI policy** against its target. All must return `{"status":"PASS"}`. The AI server must be configured and reachable; AI policies fail closed. The `cilock` CLI configures none, so under the CLI this step refuses any policy with an `aipolicy`.

Exit code 0 on pass, non-zero on any failure.

## Worked example

A two-step policy where `clone` produces source files, `build` produces a binary, and the build's command-run is constrained by a Rego rule that the build command must be exactly `go build -o=testapp .`:

```json
{
  "expires": "2030-12-17T23:57:40-05:00",
  "steps": {
    "clone": {
      "name": "clone",
      "attestations": [
        { "type": "https://aflock.ai/attestations/material/v0.3" },
        { "type": "https://aflock.ai/attestations/command-run/v0.2" },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ],
      "functionaries": [
        { "type": "publickey", "publickeyid": "ae2dcc..." }
      ]
    },
    "build": {
      "name": "build",
      "artifactsFrom": ["clone"],
      "attestations": [
        { "type": "https://aflock.ai/attestations/material/v0.3" },
        {
          "type": "https://aflock.ai/attestations/command-run/v0.2",
          "regopolicies": [
            {
              "name": "expected command",
              "module": "cGFja2FnZSBjb21tYW5kcnVuLmNtZAoKZGVueVttc2ddIHsKCWlucHV0LmNtZCAhPSBbImdvIiwgImJ1aWxkIiwgIi1vPXRlc3RhcHAiLCAiLiJdCgltc2cgOj0gInVuZXhwZWN0ZWQgY21kIgp9Cg=="
            }
          ]
        },
        { "type": "https://aflock.ai/attestations/product/v0.3" }
      ],
      "functionaries": [
        { "type": "publickey", "publickeyid": "ae2dcc..." }
      ]
    }
  },
  "publickeys": {
    "ae2dcc...": {
      "keyid": "ae2dcc...",
      "key": "<base64 PEM>"
    }
  }
}
```

The base64 module above decodes to:

```rego
package commandrun.cmd

deny[msg] {
    input.cmd != ["go", "build", "-o=testapp", "."]
    msg := "unexpected cmd"
}
```

Sign this policy with `cilock sign` before distribution:

```bash
cilock sign --signer-file-key-path policy-key.pem -f policy.json -o policy-signed.json
```

## Cross-step + external-evidence example

A release-gate policy that pulls a build step's products through to a release step's Rego, and additionally requires a separately-signed inclusion-proof envelope whose `treeRoot` matches the build's `product/v0.3` Merkle root:

```json
{
  "expires": "2030-12-17T23:57:40-05:00",
  "externalAttestations": {
    "binaryInclusionProof": {
      "name": "binaryInclusionProof",
      "predicateType": "https://aflock.ai/attestations/inclusion-proof/v0.1",
      "functionaries": [{ "type": "publickey", "publickeyid": "ae2dcc..." }],
      "required": true
    }
  },
  "steps": {
    "build": {
      "name": "build",
      "attestations": [
        { "type": "https://aflock.ai/attestations/product/v0.3" },
        { "type": "https://aflock.ai/attestations/command-run/v0.2" }
      ],
      "functionaries": [{ "type": "publickey", "publickeyid": "ae2dcc..." }]
    },
    "release": {
      "name": "release",
      "attestationsFrom": ["build"],
      "externalFrom": ["binaryInclusionProof"],
      "attestations": [
        {
          "type": "https://aflock.ai/attestations/command-run/v0.2",
          "regopolicies": [{ "name": "inclusion-proof binds build artifact", "module": "<base64>" }]
        }
      ],
      "functionaries": [{ "type": "publickey", "publickeyid": "ae2dcc..." }]
    }
  },
  "publickeys": { "ae2dcc...": { "keyid": "ae2dcc...", "key": "<base64 PEM>" } }
}
```

The Rego module on the release step reads:

```rego
package release.gate

deny[msg] {
    build_root := input.steps.build["https://aflock.ai/attestations/product/v0.3"].merkleRoot
    proof_root := input.external.binaryInclusionProof.treeRoot
    build_root != proof_root
    msg := sprintf("inclusion-proof root %s does not match build merkleRoot %s", [proof_root, build_root])
}
```

The full worked example — including the build/scan steps and the `cilock verify` recipe — lives at [`multi-step-attestationsFrom`](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/multi-step-attestationsFrom) in the examples repo.

## Changes in v4.11.0

Three policy changes in v4.11.0 can make a policy that passed on v4.10 fail or warn. Each message names the part of your policy that caused it and the fix. Keep the new version and apply the fix: the old behaviour is the less secure one.

### A FAILED verification summary no longer satisfies an external

Before v4.11.0, an `externalAttestations` entry for a SLSA VSA or Pushgate verification summary accepted any summary an allowed functionary signed, unless a Rego module denied it. A child run that failed still signs its summary (with `verificationResult: "FAILED"`), so a parent policy with no Rego on the external passed on a failed child. Now `cilock verify` refuses it and exits 1:

```text
required external attestation "release-gate" (predicateType=https://slsa.dev/verification_summary/v1) rejected by all 1 matching envelopes: ...
refused: external attestation "release-gate": signed verificationResult is "FAILED", not PASSED. Since cilock v4.11.0 an external refuses a non-PASSED verification summary even when an allowed functionary signed it ...
```

Fix it one of two ways:

- Make the run that produced the summary pass. This is the right fix when the parent should accept only a passing child.
- If the external's `regopolicies` are written to judge a failed result (for example, to accept a FAILED summary only for a named exception), set `"admitFailedVerdicts": true` on that entry of `externalAttestations`. With it set, a summary passes on any `verificationResult` those Rego modules do not deny, so they must deny every result you do not accept.

The result is read from the signed bytes by its exact key, `verificationResult`. A summary that also carries a key that differs only in case (`VerificationResult`) is judged by `verificationResult` alone.

### An OIDC issuer alone no longer pins a policy signer (library callers)

This affects Go code that calls `policysig.VerifyPolicySignature`, `workflow.Verify`, or the go-witness compatibility `witness.Verify` with `VerifyWithPolicyFulcioCertExtensions` set to an issuer only (or an issuer plus shared fields such as a trigger, ref or runner environment) and no `VerifyWithPolicyCertConstraints`. An issuer is the same for every workflow it issues tokens for, so it does not identify a signer, and such a call now refuses every keyless policy signer. To fix it, configure the identity that is supposed to sign your policies, taken from your own records (for example, the URI of your policy-signing workflow). Pick the narrowest pin that fits:

| Pin | Admits |
|---|---|
| `VerifyWithPolicyCertConstraints` with the workflow's exact URI SAN, or `BuildSignerURI` | That workflow file at that ref. Use this for a policy-signing workflow. |
| `SourceRepositoryURI`, `SourceRepositoryIdentifier`, `GithubWorkflowRepository` | Any workflow in that repository. |
| `SourceRepositoryOwnerURI`, `SourceRepositoryOwnerIdentifier` | Any workflow in any repository of that owner. |

The error shows the identity that signed the policy so you can compare the two. Do not copy that identity into your configuration: it is the signer the check refused. If it is not the signer you expect, someone else signed the policy and you should not trust it. `cilock verify` is not affected: it always passes certificate constraints (`--policy-uris`, `--policy-emails`).

### Warning: a workflow uri glob without `@`

A `certConstraint.uris` entry such as `https://github.com/acme/app/.github/workflows/release.yml*` matches every ref of `release.yml`, and also any workflow file whose name starts with `release.yml`. cilock now warns when the policy loads, and `cilock policy validate` lists it under warnings, for steps and external attestations:

```text
step "build" functionary 1: certConstraint.uris entry "https://github.com/acme/app/.github/workflows/release.yml*" has no '@', ... pin the ref that should sign, for example "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main", or write "https://github.com/acme/app/.github/workflows/release.yml@*" to allow any ref that contains no '@' (not "@**": it also matches a different workflow file whose name contains '@'); a glob matches the part before '@' ignoring case, so "@*" also admits a workflow file whose name differs only in case; the exact ref does not. This is a warning: the policy still verifies as written
```

The functionary number counts from 0. Matching is unchanged. To remove the warning, pin the ref that signs (`…/release.yml@refs/heads/main`), or write `…/release.yml@*` for any ref. In a ref glob (a pattern that contains `@`) `*` matches `/` but not `@`, so `…/release.yml@refs/tags/v*` admits this workflow at release tags, and `@*` refuses the rare ref that contains an `@`. Do not write `@**`: it also matches `…/release.yml@audit.yml@refs/heads/main`, a different workflow file. A glob matches the part before the first `@` ignoring case and the ref after it exactly, so `…/release.yml@*` and `…/release.yml@refs/tags/v*` also admit `…/Release.yml` at the same ref. An entry with no glob character, such as `…/release.yml@refs/heads/main`, is compared exactly and does not. If your repository can hold two workflow files whose names differ only in case, pin an exact ref, or pin `BuildSignerURI` in `extensions`, whose values are matched case-sensitively.

### No action needed

- Rego `deny` bodies that bind a variable after they use it (`s != "ok"; s = input.status`) were refused with `var s is unsafe` on a complete attestation. They now evaluate as OPA does.
- A policy whose Rego names a rule or variable starting with `__cilock_strict` no longer changes the result of the missing-field check.
- The comparison-type check (`EnforceRegoComparableTypes`) and the undefined-read trace (`EnforceRegoTraceUndefined`) are off in `cilock verify` and the platform.

## See also

- [Policy verification](../concepts/policy-verification.md) — the verification model
- [The spine of the graph](../concepts/the-spine-of-the-graph.md) — how cross-step links resolve via subject digests
- [Verify in a release gate](../guides/verify-in-a-release-gate.md) — practical recipes
- [witness/docs/concepts/policy.md](https://github.com/in-toto/witness/blob/main/docs/concepts/policy.md) — upstream reference (CI/lock mirrors)
