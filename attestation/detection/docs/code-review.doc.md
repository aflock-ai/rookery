---
title: code-review
description: The cilock code-review attestor signs the result of a direct code review (one reviewer session's verdict on one exact diff) as its own in-toto statement bound to the reviewed commit.
sidebar_position: 37
---

Reads the result JSON a direct-review runner wrote (`jade review worker-run` in testifysec/judge), checks its shape, and exports it as a bare in-toto statement, never inside a collection.

## What it captures

The predicate is the runner's result field for field. A field the attestor does not know is refused, never dropped.

- `head`, `base`: the 40-hex commits of the reviewed diff.
- `verdict`: `APPROVED`, `CHANGES_REQUESTED` or `INCOMPLETE`. `severity`, `scope` (`full`, `partial`, or under v0.3 `carry`).
- `config`: `source` (always `default-branch`), `mainSha`, `promptDigest`, `rubricDigest`, `model`, `effort`, `threatModel`, `threatModelDigest`, `requestedModel`, `servedModel`, `servedModelSource`.
- `execution`: `shellTool`, `sandbox`, `diffInline`, `checkout`.
- `reviewer` (`account`, `session`) and `requester` (`agent`, `session`).
- `transcriptDigest`, `findingsDigest`, `codexExit`, `reason`, `diffBytes`, `worker`, `startedAt`, `finishedAt`, `phases`.
- `timeVerified`: `finishedAt` as RFC 3339, the signed time a policy orders reviews of one head by.
- With `--attestor-code-review-v02`: `authors` (`id`, `kind` `agent` or `human`, `source`, `commit`) and `needsHuman` (`required`, `reason`). A result carrying either is signed as `https://aflock.ai/attestations/code-review/v0.2`; one carrying neither stays v0.1.
- With `--attestor-code-review-v03`: `excluded`, the files of base..head the reviewer was not shown, each as `path` (a clean repository path) and `blob` (the 40-hex blob the head holds there, all zeros for a file the head deleted). A result that lists any is signed as `https://aflock.ai/attestations/code-review/v0.3`; the list is never empty, and a person's approval never carries it.
- With `--attestor-code-review-v03`, scope `carry`: a validity review, not a code review. It says a person's approval of an earlier head still holds on this rebased head, and carries `carriedFrom` (`head` and `base` the person approved, `approval`: the sha256 gitoid of that signed approval), `interdiffDigest` (sha256 of the interdiff the validator read) and `mechanical` (`eligible`, `ruleVersion`, `rangeDiffDigest`: the mechanical carry gate's verdict). The four come together, only as v0.3, never beside `excluded`, and an `APPROVED` carry only over an eligible gate. A gate that admits code reviews reads scope `full`, so a carry never satisfies one.
- With `--attestor-code-review-v04`: `decisions`, the signed residual decisions the reviewer's prompt carried, each as `id` (`RD-NNNN`) and `gitoid` (the 64-hex gitoid of the design sign-off that signs the record). A result that lists any is signed as `https://aflock.ai/attestations/code-review/v0.4`; the list is never empty, each id and gitoid appears once, and a person's approval never carries it.
- With `--attestor-code-review-v05`: `changeId`, the change the reviewed head belongs to (a lowercase v4 UUID the worker read from the head commit's `Change-Id` trailer, never the requester's word) with `repository`, the lower-case `owner/name` from the worker's own configuration, and `findings`, the review message itself (its sha256 must equal `findingsDigest`, at most 256 KiB), so the next review can be handed it from the signed record, and `priors`, the earlier signed reviews of that change the reviewer was given (more than one when sibling reviews raced), each as `head` (40-hex; the reviewed head itself for a rerun) and `findingsDigest` (the 64-hex `findingsDigest` of that review), each listed once. A result carrying any of them is signed as `https://aflock.ai/attestations/code-review/v0.5`; one that names its change (`changeId` with `repository`, which then must carry `findings` unless its message is empty) has a second subject, `https://aflock.ai/attestations/code-review/v0.5/changeid:<repository>/<changeId>` with `sha256=<sha256 of repository/changeId>`, so a gate can find every signed review of one change; `priors` needs `changeId`, `changeId` and `repository` come together, neither is for scope `carry`, and a person's approval carries neither.
- With `--attestor-code-review-v06`: `diffDigest`, the lowercase sha256 hex of exactly the diff bytes the reviewer's prompt carried (the kept prefix when `scope` is `partial`, the diff without the `excluded` files when it lists any), so the review is bound to what it was shown, not to what head and base re-derive later. A result carrying it is signed as `https://aflock.ai/attestations/code-review/v0.6`, whatever older fields it also carries (each still needs its own switch); a result without it keeps its older type. It is never null or empty, never for scope `carry` (a carry signs `interdiffDigest`), and a person's approval never carries it. A v0.6 result that names its change has its change subject named under v0.6: `https://aflock.ai/attestations/code-review/v0.6/changeid:<repository>/<changeId>`.
- With `--attestor-code-review-v07`: `targetRef`, the full ref of the branch (`refs/heads/<branch>`) that held both `base` and `config.mainSha` when the review was signed, as the signer read that branch from Pushgate's copy of `repository` with its own agent credential, never the requester's word or the worker's own refs. It comes with `repository` (the lower-case `owner/name` from the signer's configuration, with or without `changeId`) and `diffDigest`. A result carrying it is signed as `https://aflock.ai/attestations/code-review/v0.7` (each older field still needs its own switch); a signer that could not verify the branch signs no v0.7 copy. It is never null or empty, never for scope `carry`, and a person's approval never carries it. A v0.7 result that names its change has its change subject named under v0.7.

A person's approval is the second form the result can take. It has an `approval` block (`kind`: `review` or `bypass`, plus a non-blank `reason`) and only `head`, `base`, `verdict` (`APPROVED` or `CHANGES_REQUESTED`), `severity`, `scope`, `startedAt`, `finishedAt` and, under v0.2, `authors`. It has no `config`, `execution`, `reviewer` or `requester`; the signer's certificate says who the person is. The block may carry `resolves`, a non-empty list with one entry per agent review the person answers, each review once: `findingsDigest` (the 64-hex `findingsDigest` of that review) and `criticals`, the ids `C<n>` of its critical lines the person decided, at least one, each once; it is never null, and only `--attestor-code-review-v05` accepts it.

One subject per review, and a second for a v0.5 review that names its change: `<predicate type>/commithash:<head>` (for example `https://aflock.ai/attestations/code-review/v0.1/commithash:<head>`; a carry is always v0.3) with digest `sha1=<head>`. Base and main are not subjects, so a digest search never finds the review as evidence about another commit. A v0.5 result also carries `https://aflock.ai/attestations/code-review/v0.5/changeid:<repository>/<changeId>` with digest `sha256=<sha256 of repository/changeId>`, which names a change, never a commit.

The attestor records every verdict as it is. It does not decide whether a push is admitted; write that rule in policy.

## When to use

On the machine that ran the review, signed by the reviewer's own identity:

```
cilock attest --step code-review -a code-review --attestor-code-review-result review.json
```

## Flags

- `--attestor-code-review-result <path>`: the runner's result JSON. Default: `$CODE_REVIEW_RESULT`.
- `--attestor-code-review-v02`: accept a result carrying `authors` or `needsHuman` and sign it as v0.2. Default: `false`.
- `--attestor-code-review-v03`: accept a result carrying `excluded` and sign it as v0.3. Default: `false`.
- `--attestor-code-review-v04`: accept a result carrying `decisions` and sign it as v0.4. Default: `false`.
- `--attestor-code-review-v05`: accept a result carrying `changeId`, `repository`, `priors` or `findings` and sign it, and every result but a carry, a person's approval too, as v0.5. Default: `false`.
- `--attestor-code-review-v06`: accept a result carrying `diffDigest` and sign it as v0.6. Default: `false`.
- `--attestor-code-review-v07`: accept a result carrying `targetRef` and sign it as v0.7. Default: `false`.

## How a verifier consumes this

A policy external of `predicateType` `https://aflock.ai/attestations/code-review/v0.1` with `commitSubject` `https://aflock.ai/attestations/code-review/v0.1/commithash:` binds the statement to the pushed commit, its functionaries pin the reviewer identities, and a `timestampConstraint` makes the newest review of the head decide.
