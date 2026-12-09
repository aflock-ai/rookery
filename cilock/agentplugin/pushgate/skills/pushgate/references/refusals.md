# Reading a Pushgate refusal

Every refused push is written to stderr twice. The prose is for your human and
may be reworded. The JSON is the contract. It arrives on a line containing
`pushgate-challenge: `, indented and prefixed by Git with `remote: `. Take
everything after `pushgate-challenge: ` on that line and parse it as JSON.

| Field | What to do with it |
| --- | --- |
| `decision` | Always `DENY` on a refusal, including when the platform was down. Never read it as "maybe". |
| `evaluated` | `false`: no policy evaluation happened. Your evidence was never judged and is still good. Push the same commit again. Do not re-run cilock, do not amend, and do not re-mint. `true`: a real judgment. Act on `missing_evidence`. |
| `commit`, `commits` | The commit(s) you must produce evidence **for**. Attesting a different commit is the most common way an honest retry still fails. |
| `missing_evidence[]` | One entry per failure that refused the push. Do **every** entry before you push again, not only the first. `command` is the exact cilock line that produces what is missing; a release entry can carry `commands[]`, one per failed step. `command: null` is not a pass. Read `type`. |
| `missing_evidence[].commit`, `.refs` | The commit this entry is for, and the pushed refs that carry it. Run the entry's command with that commit checked out. On a push of several refs, entries can name different commits. |
| `missing_evidence[].release` | The signed policy release that refused, by `release_id`. Two releases can require the same step name: those are two entries, each run once. |
| `warnings[]` | Failures in warn mode, same shape. They did not refuse the push. Nothing in them is required. |
| `complete` | `true`: `missing_evidence` lists every failure that refused the push. `false`: the challenge was cut for size and `missing_evidence_omitted` more exist (`missing_evidence_count` in all). Do the listed entries, push, expect the next refusal to name the rest, and tell your human. Absent on an older gate, whose list may name one policy of several. |
| `retry_without_changes` | `true` when every failure that refused the push is retryable: a stale nonce or a platform outage. `false` means pushing the identical bytes again returns the identical answer. Warnings never affect it. |
| `refused_command`, `refused_commands[]` | The exact argv a rule refused, shell-quoted, beside a denied step's re-run form. Diff it against what you ran. Never re-run it unchanged. `null` means the rule refused the result (for example an exit code), not the argv. |
| `policies[]` | The policies this push was judged against. `readable_by` says who can open each `url`: `anyone`, or `signed-in human` for a signed release. Do not spend a push credential trying to open a human-only page. |

## Denied versus missing evidence

- `build-attestation`: the policy requires a traced build ("Require tracing
  for builds"), and this commit has none that passes. Run its `command`, which
  is `cilock run --step push-build --trace ... -- <build>`, on Linux. Run the
  build tool itself (`go build`, `cargo build`, `cmake --build`,
  `buildah build`), not `make` or a script. Trace only the build. The tests
  are a separate entry, and they are not traced. Push the same commit again.
  When a test or metadata entry is not listed beside it, those already passed:
  do not run them again.

- `release-step-missing`: no evidence for the step on this commit. Run its
  `command` and push again.
- `reason_codes[]` on a release entry names each step's cause:
  `step.evidence_missing` (no evidence; `params.attestors` lists what its
  command records), `step.attestation_missing` (your evidence lacks the
  attestors in `params.attestors`: run the step's `command`, which records
  them, on the same commit), or the policy rule's code. Both step codes mean
  push the same commit again after the command.
- `release-step-failed`: evidence exists and a rule refused it. `command`
  starts with "fix the cause named in detail". The commit stays the same unless
  its own contents cause the failure: a failing test in the code needs a new
  commit, but a missing tool, a network the step cannot reach, or a wrong
  command is fixed by recording the step again and pushing the same commit.

- **The build host's closure does not match the commit's `flake.lock`.** A
  `release-step-failed` whose detail says the `nix` evidence's `flake.lock` or
  closure is not the approved one, or that the step ran a `/nix/store` binary
  outside the approved closure. It means the machine that ran the step is not
  the environment this commit pins. The evidence is genuine and the rule is
  doing its job. The sanctioned fix is to bring the host to the commit: have it
  build and switch to the closure of this commit's `flake.lock` by the
  project's normal route, check out the commit, record the step again with
  [the nix wiring](nix.md), and push the same commit. If the lock itself must
  change, that is a new commit, and approving the new closure is the policy
  owner's act. If you cannot bring the host to the lock, stop and tell your
  human which paths differ (the `closure` list in the `nix` evidence names
  them). Do not edit `flake.lock` to match the host, switch to a profile because its closure
  passes, override inputs or run `--impure` to steer the result, remove `nix`
  from the attestor list, or reuse another machine's evidence. Each of those
  makes the rule pass without making the claim true.

## Types that need a human

- `release-owner-action`: no command can fix it. Stop and give your human the
  `owner_action` sentence.
- `release`: the gate could not turn the signed verdict into a command. Show
  your human the refusal.
- `signer-*` (for example expired, revoked, out of scope): your agent identity
  cannot satisfy the gate. The fix is a new enrollment ceremony or a scope
  change, and both are the human's acts. Never fall back to a human session.

## Admitted but not landed

A push to `refs/for/main/<name>` can pass the gate and still not land. Its
report then has no challenge: it ends with a `pushgate-land:` line naming a
code and a `pushgate-land-refusal:` JSON document. Look the `code` up in
[landing-reasons.md](landing-reasons.md), which says what it means, the fix,
who acts, and whether the same commit can be pushed again.

## Stop conditions

- The same refusal after you ran its remedy: stop and show the human the full
  message.
- A remedy that asks for anything broader, such as a raw key, a wider token, a
  disabled policy, or a Product binding: that is not a Pushgate remedy. Stop
  and report it.
