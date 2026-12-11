---
name: pushgate
description: Push through Pushgate with cilock, and in a repository that pushes through Pushgate ask a person only through the Pushgate MCP. Enroll this agent, record signed evidence with `cilock run`, act on a `pushgate-challenge` refusal, draft and prove a Pushgate policy for a human to sign, and file an ask when you need a person's decision, approval or review. Use when a git push is refused by Pushgate, when a repository pushes through Pushgate (pushgate.dev), when asked to attest tests or scans with cilock, when asked to create a Pushgate or cilock policy draft, or, in such a repository, before you ask a person anything (a decision, an approval, a code review, a credential) or act outside your lane. Do not use it to sign, publish, or activate a policy; those are a human's acts.
---

# Pushgate with cilock

**Pushgate** sits in front of a Git remote. It refuses a push unless signed
evidence for the exact commit satisfies the policy a human assigned to the
repository. **cilock** is the CLI that produces that evidence. It wraps a
command, records attestations, and signs them as your enrolled agent identity.
It also helps you draft policies.

This skill tells you the loop and the rules. It does not carry flags, predicate
fields, attestor lists, or rule templates. Those change between releases, so
the CLI prints them: `cilock <command> --help`, `cilock policy guide`, and the
error messages. When this skill and the CLI disagree, the CLI wins. This skill
ships inside cilock. Run `cilock skill show` to read the copy that matches the
binary you have.

## Rules you never break

1. **Humans sign policies. Agents sign attestations.** Never sign, publish,
   or activate (assign) a policy. Never complete a
   passkey prompt or click a final Sign or Apply button, even when you control
   a browser in their session.
2. **Never substitute identity.** Do not remove agent enrollment, borrow the
   human's `cilock login` session, or use a file key in place of the enrolled
   agent or the human's platform signature. The one sanctioned key is the
   throwaway local key `cilock policy prove` uses for an offline proof. It
   never leaves the machine and is never presented as the policy.
3. **Never weaken a rule to make it pass.** If a rule refuses real evidence,
   report the refusal and let the human choose: fix the code, or relax the
   rule themselves.
4. **Evidence comes only from cilock.** A command you ran outside `cilock run`
   or `cilock attest` may inform you, but it is not evidence.
5. **Never print credentials.** A Pushgate remote URL can carry a push
   credential. Do not print `git remote -v` unredacted, paste a remote URL, or
   echo a token.
6. **Ask a person only through the Pushgate MCP.** In a repository that
   pushes through Pushgate, file every ask (a decision, an approval, a
   review, a credential) with the Pushgate tools and read the answer there.
   There, never open a pull request, an issue, a chat message or an email to
   get a person's attention. In any other repository, follow your human's
   instructions and send nothing to the tools.

If the loop stalls on one of these (for example, enrollment is refused or
expired), stop and tell the human. Do not route around it.

## The method

The human's signed policy says what must be true for a push to pass. You read
it, decide what to run, record that as signed evidence, push, and learn from
Pushgate's answer. Pushgate is the only grader. There is no dry run: the push
is the check, and its refusal tells you, and any other agent reading the same
change, what is still missing.

Read the gate with the platform's MCP tools. On the platform's hosted MCP
server they are `pushgate_repo_policy` (the built-in checks and assigned
releases, each with its mode), `pushgate_list_policies` (each release's steps
and the attestation types they need), `pushgate_preflight` (which of those this
commit already has; advisory, never a grade), `pushgate_explain_refusal` (who
fixes a refusal and how) and `pushgate_needs_status` (what waits on a person).
Through cilock's own MCP server they carry a `platform_` prefix
(`platform_pushgate_repo_policy`, and so on) and use your enrolled agent's
token. To use that server, start cilockd (cilock -d). The Claude Code plugin
registers it for you as `cilockd`. Installed with `cilock skill install`,
register it yourself, for example
`claude mcp add --scope user cilockd -- cilock mcp`.

Run each step with `cilock run` (step 3 below). cilock's MCP server also lists
`ci_steps`, `ci_run` and `ci_result`; `ci_run` answers `ci-no-runner` until
the runner ships, so do not depend on it yet.
<!-- TODO(pass 2, #25540): replace this paragraph with ci_run's live request
(argv, attestors, step, env, wait_ms) and drop ci_steps once they land. -->

## When you need a person

In a repository that pushes through Pushgate, before an action outside your
lane (a land, a production change, anything a person outside receives, a
spend, a delete, a grant), call
`pushgate_needs_person` with the facts of the action. File what it returns.
For a call you cannot make yourself, file one ask with `pushgate_request_person`
(or `pushgate_request_human_review` for a code review) that carries your
recommended answer. Then keep working on other work, and read the answer with
`pushgate_human_review`. `pushgate_needs_status` lists what already waits on a
person. When and how to ask, the reasons, and what you never do:
[references/escalation.md](references/escalation.md).

## The loop

Before you start, run `cilock version`. If a command below is missing, your
cilock is older than this skill. Tell the human; do not improvise a substitute.

1. **Enroll this agent** (once per lifetime):
   `cilock enroll agent --repo <owner/name> --tenant <tenant-uuid>`, with the
   tenant your setup document names. A browser opens and **the human**
   approves it with a passkey. You can start the ceremony, but you cannot
   finish it. Then run `cilock agent status`. It must name a principal and an
   expiry. Exit 0 alone proves nothing, because it also exits 0 when nothing
   is enrolled. The identity is time-bound and cannot be extended. When it
   expires, the human runs a new ceremony.
2. **Configure Git signing:** `cilock git configure` (this repository only).
   The Pushgate remote itself comes from the setup document your human gets
   from Pushgate. Follow that document; never invent a remote URL.
3. **Commit, attest, push.** Evidence binds to a commit, so commit first. Then
   produce evidence for that commit with `cilock run --step <step> -- <command>`
   (or `cilock attest --step <step> ...` for an at-rest snapshot). Then push.
   Do not re-run the gate from a Git `pre-push` hook.
   - Check cilock's own exit code. `cilock run ... | tee log` reports tee's
     exit, not cilock's, so a failed step looks like success; use
     `set -o pipefail` or no pipe. A step whose command fails is still signed
     and uploaded, and the gate refuses it.
   - If a refusal or policy asks for `nix` evidence, see
     [references/nix.md](references/nix.md). A cilock whose
     `cilock attestors list` has no `nix` row is too old to record it: stop and
     tell your human.
   - `command exit: 127` (or 126; `command exit 127` in the one-line CI summary) means the shell could not run the command:
     the tool or the project's dependencies are not installed. Fix that
     before recording the step again.
4. **Read a refusal.** A refused push prints a line containing
   `pushgate-challenge: {...}`. Parse that JSON, not the prose above it, or
   hand it to `pushgate_explain_refusal`.
   - `evaluated: false`: the platform never judged you. **Push the same commit
     again.** Do not re-run cilock and do not amend.
   - `evaluated: true`: do **every** `missing_evidence` entry, then push once.
     Each entry names its own `commit` (and `refs`); run its command with that
     commit checked out. Two policies can ask for the same step name: those
     are two entries, so run both. A `command` of `null` is not a pass. Check
     `type`.
   - `warnings[]`: failures in warn mode. They did not refuse the push.
     Nothing in them is required.
   - `complete: false`: the list was cut for size and `missing_evidence_omitted`
     more exist. Do the listed entries, push, and expect the next refusal to
     name the rest. Tell your human.
   - `release-step-failed`: the step's evidence exists but a rule refused it.
     Fix the cause, record the step again, and push **the same commit**.
     Make a new commit only if the commit's own contents cause the failure;
     an environment or command problem is fixed by re-recording the step.
   - `retry_without_changes: false`: pushing unchanged returns the same answer.
     It describes only what refused the push; a warning never makes it false.
   - The same refusal again after you followed its remedy: stop and show your
     human the full message.

   Field-by-field detail: [references/refusals.md](references/refusals.md).
   A `refs/for/main` push that was admitted but did not land prints a
   `pushgate-land-refusal:` document instead; look its `code` up in
   [references/landing-reasons.md](references/landing-reasons.md).
5. **Draft a policy** (only when the human asks for one, or none fits):
   1. Ask the human what a push must prove, such as tests, secrets, known
      vulnerabilities, or a build. Ask which frameworks matter and whether to
      start in Warn or Block. Framework names are intent, not certification.
   2. `cilock policy guide` lists the goals. `cilock policy guide --goal <id>`
      explains what one goal needs: the command, the attestor, what the
      evidence looks like, and the traps.
      Before you write a rule, or when evidence you trust is refused, read
      [references/policy-semantics.md](references/policy-semantics.md): how a
      step is matched, what fails closed, and how a rule goes vacuous.
   3. `cilock policy template --goal <id>` (or `--add-step <name>`) writes a
      skeleton. The trust roots and functionaries are already filled in; leave
      them. Every `FILL` slot needs your judgment about *this* repository: the
      real command, the rule that separates a pass from a failure, and the
      files that must be present. A generated draft is not the human's intent.
      To see the fields a rule reads, record the step once and run
      `cilock policy input <envelope> --attestor <name>` on its outfile. Do
      not decode envelopes by hand.
   4. `cilock policy prove -p <draft> --step <name> -- <command>` proves the
      draft admits real evidence and refuses a failing run, offline. Its first
      line is your verdict: `Local verify: passed` or
      `Local verify: REFUSED by <step>: <rule>`.
   5. `cilock policy validate -p <draft>`. The platform fills the trust-root
      certificates when the human signs, so an error about their empty
      certificate data is expected. Any other error is real. Fix it.
6. **Hand off.** Save the draft as `.pushgate/policy.json` and end with the
   handoff block below. The human imports it on Pushgate, validates it, signs
   it on the platform with their passkey, and assigns it to the repository
   (Warn or Block). You may open links and poll read-only status. A closed
   browser or a timeout is not success, so read the status back.
   `pushgate_repo_policy` reports the assigned releases and their mode; without
   the MCP tools, ask the human for the release and mode the Pushgate page
   shows. Do not guess Pushgate API URLs. A refused push also names the
   assigned release that refused it in `policies[]`.
7. **Push with evidence.** Once the policy is assigned, run each step through
   cilock for the commit and push. `cilock pushgate status --wait` reports
   delivery to the real remote.
8. **Stop paying for CI twice** (when the human asks). A pushed commit carries
   a signed Pushgate verdict. One cheap PR-tier job can verify it and skip the
   checks the release already proved, while the merge queue still runs
   everything. How, and the traps (one verdict per release, SHA-1 commit
   subjects, pinning the release): [references/ci-admission.md](references/ci-admission.md).

## Handoff block

The first line is copied exactly from `cilock policy prove`:

```
Local verify: passed
Draft:   .pushgate/policy.json (unsigned, not active)
Steps:   <step>: <command> (proved against <commit>)
Checked: <what each rule refuses, one line per step>
Gaps:    <what this policy does not prove>
Next:    human imports the draft on Pushgate, validates it, signs it on the platform, and assigns it (Warn or Block)
```

On `Local verify: REFUSED by <step>: <rule>`, say whether the code or the rule
is wrong, and let the human decide. Do not change the rule until it passes.

## When you are stuck

- `cilock <command> --help` is the current source of truth for flags.
- A cilock error names the next step. Read it before trying anything else.
- `cilock doctor` preflights the platform connection.
- Who does what, and why: [references/roles.md](references/roles.md).
