---
title: githubwebhook
description: The cilock githubwebhook attestor verifies a GitHub webhook payload's HMAC-SHA256 signature and signs the parsed payload and event name into in-toto evidence.
sidebar_position: 12
examples_repo: 21-githubwebhook
---

Verifies a GitHub webhook payload's HMAC-SHA256 signature against a configured shared secret and records the parsed payload plus event name so a verifier can prove which webhook delivery triggered the pipeline.

## What it captures

The attestor struct has two JSON-tagged fields written into the predicate:

- `payload` (`map[string]interface{}`) — the full webhook body parsed as JSON.
- `event` (`string`) — the GitHub event name (`push`, `pull_request`, `pull_request_review`, `workflow_job`, `check_suite`, or any other delivered event).

For known events, the attestor also derives subjects and back-references from the parsed payload:

- Always: `event:<name>`, plus `reponame:` / `repourl:` (from `repository.name` / `repository.html_url`) and `sender:` (from `sender.login`) when present.
- `push`: one `commit:<sha>` subject per entry in `commits[]`, plus author username/email hashes.
- `pull_request` / `pull_request_review`: `pullrequest:<html_url>`, `pullrequestheadref:`, `pullrequestheadsha:<sha>`, and (when set) `mergecommitsha:<sha>`. Head SHA and merge SHA are also emitted as back-refs so the webhook attestation can be chained to downstream git/build attestations.
- `workflow_job`: `workflowjob:<id>`, `workflowrun:<run_id>` (hashed) and `workflowjobheadsha:<sha>`. No back-refs.
- `check_suite`: `checksuite:<id>` (hashed) and `checksuiteheadsha:<sha>`, only when the suite id is an exact integer and the head SHA a full lowercase hex object name. No back-refs.

Neither the raw body bytes nor the received HMAC signature are written into the predicate — they are consumed only to validate the delivery.

## When to use

For self-hosted CI (Jenkins, Tekton, custom runners) that receives GitHub webhook deliveries directly and needs to prove "this build was triggered by a webhook GitHub actually signed." Not needed inside GitHub Actions itself — use the [`github`](./github) and [`github-action`](./github-action) attestors there.

## Flags

None. The attestor has no CLI surface in cilock today; it is configured in-process via Go options (`WithBody`, `WithSecret`, `WithRecievedSignature`, `WithEvent`) by an embedding application that has already received the webhook.

## Output shape

```json
{
  "payload": {
    "repository": { "name": "rookery", "html_url": "https://github.com/aflock-ai/rookery" },
    "sender":     { "login": "octocat" },
    "pull_request": {
      "html_url":         "https://github.com/aflock-ai/rookery/pull/42",
      "merge_commit_sha": "deadbeef...",
      "head": { "sha": "cafef00d...", "ref": "feature/x" }
    }
  },
  "event": "pull_request"
}
```

## Gotchas

- **HMAC verification is mandatory and fail-closed.** `Attest()` returns an error if any of `body`, `secret`, or `receivedSig` is empty, and computes `HMAC-SHA256(body, secret)` and compares it (constant-time) against the hex value after stripping the `sha256=` prefix from the `X-Hub-Signature-256` header. A mismatch aborts attestation; no partial record is emitted.
- **Secret comes from the embedder, not a flag.** Because there is no CLI wiring, the shared secret must be supplied by whatever component invokes the attestor in-process. Do not pass it on the command line.
- **Payload bytes must be the exact bytes GitHub signed.** Any re-serialization (pretty-printing, key reordering) before passing to `WithBody` will fail HMAC verification.
- **Unknown event types still attest.** If `event` is not `push`, `pull_request`, `pull_request_review` or `workflow_job`, the payload and event are still recorded, but no event-specific subjects or back-refs are derived (a debug log is emitted).
- **cilock-native.** This attestor exists only in rookery/cilock; there is no upstream witness equivalent.

## CLI example

See the constraint summary + reproduction recipe at [https://github.com/aflock-ai/attestor-compliance-examples/tree/main/21-githubwebhook](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/21-githubwebhook). This attestor is currently blocked or doc-only — the linked example explains why and shows the recipe to validate once the constraint is removed.

## See also

- [Catalog row](../reference/attestor-catalog)
- [`github`](./github)
- [`github-action`](./github-action)
