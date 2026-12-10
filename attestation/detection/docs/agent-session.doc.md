---
title: agent-session
description: Bind an attested action to the coding-agent session it ran in, by the RFC 6962 head of the session's transcript log and a consistency proof from the previous checkpoint. No transcript text; satisfies no policy requirement by itself.
sidebar_position: 5
examples_repo: agent-session
---

`agent-session` records which coding-agent session an attested action ran in,
and where in that session's transcript it happened. `cilock session start`
keeps a local, append-only log of the session: every line the harness (Claude
Code, Codex) writes to its transcript is a record with a salted leaf hash, and
the log has RFC 6962 tree heads. While the enrolled agent's session is live,
`cilock run`, `cilock attest` and the push signer add this record to the
collection they already sign, so the action, its commit and a position in the
transcript are bound by one signature, dated by the timestamp authority.

## Validated invocation

It is never selected with `-a` and takes no options; cilock adds it.

```bash
cilock session start --hook --adapter claude-code < session-start-payload.json
cilock run --step test -- go test ./...      # carries agent-session/v0.2
```

## What gets captured

- `session`: the session id, a UUIDv5 of the agent's SPIFFE ID, the node
  (`none` when no node vouches), the start time and a nonce, with those inputs,
  so a verifier recomputes the id and compares the agent with the signer;
  the parent session of a child; the harness (`claude-code`, `codex`,
  `opencode`, `git`) and the harness's own session id.
- `action`: `run`, `attest`, `review`, `mint` or `push`.
- `treeHead`: the log's size and RFC 6962 root when the action started.
- `previous` and `consistency`: the head of the session's previous checkpoint
  (for a push, the head the platform last admitted, and `admittedRevision`)
  and the RFC 6962 consistency proof from it to `treeHead`. A session's first
  checkpoint omits `previous` and carries `"consistency": []`.
- `segment`: the digest, size and range of the segment object the client
  uploads for this checkpoint once its collection is written: records from the
  size the platform last acknowledged to `treeHead.size`. Omitted when capture
  is off, nothing new was logged, or an earlier segment is still being sent.
- `epoch`: increases when the harness rewrote its transcript.
- `capture`: the tier (`hooks`, `plugin`, `launcher`, `git`) and the adapter.

## Why this shape

The heads commit to the transcript without carrying it: a leaf is
SHA-256(salt || 0x00 || line) with a per-session salt kept on the machine, so
no line can be guessed from the record. The record has no subjects, materials,
products, backrefs or exports, because any of them would let agent-written
data shape what a policy resolves. cilock refuses to sign a record whose id
does not recompute, whose roots are not 64 lowercase hex, or whose consistency
proof does not verify.

## Validate it locally

Start a session, run two attested actions, and read the second collection:
its `previous` is the first's `treeHead`, and the RFC 6962 proof in
`consistency` verifies from one to the other. Rewrite a line of the transcript
and run a third: its `epoch` is one higher and it has no `previous`.

## How a verifier consumes this

It satisfies no policy requirement by itself and is never an identity. The
Pushgate session built-in may require it present on an agent push, checks
that it names the pushing agent, and checks continuity from heads alone
(O(log n) hashes); it never reads the transcript. The session is bound to the
pushed head by the collection this record rides, whose Git observation names
that head; earlier commits are covered by ancestry, so attribution is per
push, not per commit.

## Notes

- A transcript is Observed (harness) at best: the harness wrote it.

## Gotchas

- The record is added only for an enrolled agent principal's signature; a
  human's `cilock login` never carries a session.
- With both `CLAUDE_CODE_SESSION_ID` and `CODEX_THREAD_ID` set, cilock guesses
  neither: the action carries no checkpoint, and `CILOCK_SESSION_ID` does not
  select one (it would name the outer harness's session for the inner one's
  action).
- `previous` of a run or attest is the head of the last collection of the
  session that was written, so the chain is one line. A session's actions are
  checkpointed one at a time: an action that overlaps one being signed (a
  parallel run, or a `cilock run` inside another) carries no record, and
  cilock warns. When an action's outcome was never recorded (it was killed,
  or the state write failed after its collection was written), the next
  checkpoint starts a new `epoch` rather than name a `previous` that may not
  be signed.
- `capture.tier` is `hooks` only for a session a harness hook started
  (`cilock session start --hook`). A session started by hand is named by no
  tier, so its actions carry no checkpoint.

## FAQ

**Does this prove what the agent did?** No. It proves which transcript position
the agent's signed action names. What the transcript says is what the harness
wrote.

## See also

- `alps-evidence`: which coding agent invoked cilock.
- `code-review`, `change-approval`: review and approval records.
