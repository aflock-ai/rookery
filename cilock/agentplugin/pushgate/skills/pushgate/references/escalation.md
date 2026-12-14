# Asking a person

You ask a person for a decision, an approval, a review, a credential, or a
physical act only through the Pushgate MCP. Each ask is one record. The human
answers it on the platform, in one list, and the answer is signed where the
act needs a signature. You do not choose another channel.

## The tools

Each tool is on the platform's hosted MCP server. Through cilock's MCP server
it carries a `platform_` prefix and uses your enrolled agent's token.

| Hosted | Through cilockd | What it does |
| --- | --- | --- |
| `pushgate_needs_person` | `platform_pushgate_needs_person` | Asks the policy bound to the repository whether an action needs a person. Read-only. |
| `pushgate_request_person` | `platform_pushgate_request_person` | Files one ask of any reason except `code_review`. |
| `pushgate_request_human_review` | `platform_pushgate_request_human_review` | Files one code review for one head. |
| `pushgate_human_review` | `platform_pushgate_human_review` | Reads one filed ask, of any kind, by its id. |
| `pushgate_needs_status` | `platform_pushgate_needs_status` | Lists what waits on a person now. Read-only. |

Before you call a tool, read its input schema from the server's tool list.
The arguments below are the documented contract. When the schema and this
page disagree, the schema wins.

- `pushgate_needs_person`: `repo` (owner/name), `commit` (the full SHA you
  work at), `ref` (your branch), and `facts`: an object with any of `change`,
  `docs`, `action` and `denial`. For an action, `action` carries `type` (for
  example `outbound_send`, `prod_write`, `delete`, `purchase`), `target`, and
  where they apply `recipients`, `amount` and `currency`. The answer has
  `policy` (`found` or `none`) and `requests[]`, each with `reason`, `rule`,
  `reversible`, `auto_options` and `detail`.
- `pushgate_request_person`: `repo`, `commit` (40 hex), `ref`, `reason`,
  `type`, `rule`, `question`, `options`, `default`, `subject`, `facts`, and
  optionally `expires_in_hours`. It answers `{id, url, status, expires_at}`,
  and `supersedes` when it replaced an earlier ask.
  - `type` is what the person does: `approve`, `choose`, `grant`, `sign_in`
    or `do`. The platform fixes the options for every type but `choose`.
  - `options` (2 to 8, each `{id, label}`): send them only for `choose`.
  - `default` is your recommendation and one of the options. It is required
    for `choose`, and whenever `rule` is `""`. With a default, the person can
    accept your answer in one tap.
  - `rule`: pass the `rule` that `pushgate_needs_person` returned, or `""`
    when you ask on your own.
  - Never pass `reversible`. The policy sets it.
- `pushgate_request_human_review`: `repo`, `head` (40 hex), `change` (the
  change name), `reason`, `why_human`, `review_pattern`, `look_at` (1 to 10
  items), and optionally `expires_in_hours`. The platform fills the review
  history from signed reviews. You never write it.
- `pushgate_human_review`: `id`, and `wait_seconds` (0 to 50) to hold the
  read while the item is `open`. It reads an ask of any kind.

### If a tool is not listed

A hosted tool appears only when the platform has it turned on. If the tool you
need is not listed, tell your human in one message in your own session: what
you need, the reason from the list below, and your recommended answer. Then
block only that subject and keep working on the rest. Do not improvise
another channel, and do not act as if the answer were yes.

If `pushgate_needs_person` is not listed, or it returns an error, you cannot
read the policy. For an action outside your lane, that is a reason to ask,
never permission to act. File the ask with `pushgate_request_person` (`rule`
`""`) when that tool is listed, so the ask has a record. Tell your human only
when it is not.

If `pushgate_human_review` is not listed, you cannot read an answer. Give
your human the ask's `url` once and block only that subject. What their word
is worth depends on the ask's type: see "A person's word and the platform's
answer" below. An `approve` or `grant` ask stays blocked until the tool is
listed and shows `status=signed` and `decision=approve`.
Do not read the item page yourself.

## The rules, in order

R0 and R1 always apply. R2 comes before every ask you raise yourself. R3
decides whether you ask at all. When you ask, R5 to R7 name the ask for their
cases, and R4 says what every ask you raise carries.

- **R0 Policy first.** Before an action outside your lane (a land, a
  production change, anything a person outside receives, a spend, a delete, a
  grant of access), call `pushgate_needs_person` with the facts of the action.
  For each request it returns, file one ask and block only that subject. Keep
  working on everything else. A request whose `rule` ends in
  `#policy-unreadable` is a real request: file it. With `policy: none`, no
  bound release says what needs a person; follow your human's own
  instructions. R0 applies in a repository that pushes through Pushgate. In
  any other repository there is no policy to ask: follow your human's
  instructions, and do not send its facts to the tool.
- **R1 Hard lines are policy.** Your organization's lines (what is never sent,
  spent, or deleted without a person) live in its policy, and R0 returns them.
  Do not reconstruct them, and never widen an exception.
- **R2 Find it first.** Search the code, the docs, the decision records and
  the logs, then ask another agent, before you ask a person. An ask for
  something written down is a defect in the tool that should have answered.
  When the search does not answer it, go on to the rule below that applies.
- **R3 Reversible and in your lane: decide.** Act, and record the decision and
  its reason in the commit message or your work log. That record is not a
  request.
- **R4 A real call: one request, with your answer.** For a choice
  (`type` `choose`), give closed `options` and set your recommendation as the
  `default`, so the person can accept it in one tap. An ask you raise yourself
  (`rule: ""`) without a `default` is refused at filing. One decision is one
  request, not a list of questions. A code review carries its brief instead
  (R5).
- **R5 Review loops.** When agent reviews of the same change raise the same
  class of critical finding in 3 or more rounds, stop the loop and file
  `pushgate_request_human_review`. Say in `review_pattern` why the rounds keep
  failing. The policy may raise this itself (rule `review-loop`).
- **R6 Credentials before they expire.** When you can see a credential expire
  within 24 hours, ask before it blocks you (`credential`). Put every
  credential you need into one ask: name each one and ask for a sign-in or a
  renewal with its issuer. Never put a secret value in the ask, and never ask
  for one in the answer.
- **R7 Physical acts.** For something only a person can do with their hands
  (`physical_action`), file one ask with one action and the event that shows
  it is done. Nothing is signed.

## Filing and waiting

1. File the ask and keep working on other work. Block only its subject.
2. Give your human the item's `url`. They answer on the platform. You never
   answer for them.
3. Read the answer with `pushgate_human_review` and a `wait_seconds`, so the
   server holds the read. Read it when you come back to that subject. If it is
   still `open` or `signing`, work on something else and check again later.
4. `status` is `open`, `signing`, `signed`, `expired`, `superseded` or
   `withdrawn`. For `signed`, read `decision`. For `superseded`, follow the
   successor's id. Neither `expired` nor `withdrawn` grants approval.
5. The answer is a pointer, not proof. After an approved code review, push
   the same head. The gate verifies the signed approval itself.

### A person's word and the platform's answer

For an `approve` or `grant` ask (reasons `risky_action`, `spend`,
`code_review`, `design_signoff` and `permission_denied`), a person's spoken or
chat answer never stands in for the platform's answer. Stay blocked on that
subject until `pushgate_human_review` shows `status=signed` and
`decision=approve`. If the tool is missing, the subject stays blocked
until the tool is listed and shows `status=signed` and `decision=approve`.
Neither a "yes" in your session nor a report of what the item page
shows unblocks it. Keep working on other work, and tell your human once that
the subject is waiting on `pushgate_human_review`. Even with
`status=signed`, a missing or different `decision` keeps the subject blocked.

For a `choose`, `do` or `sign_in` ask, you may act on the human's word.
Record what they said, and when, in your work log, and leave the item for the
human to close on the platform.

## Reasons

Every ask carries exactly one of these.

| Reason | When |
| --- | --- |
| `product_decision` | A call about what to build or how it behaves that only a person can make. Bring your recommended answer. |
| `credential` | You need someone to sign in, or to renew or grant a credential. |
| `risky_action` | The policy says an action needs a person first. |
| `spend` | The action costs money. |
| `code_review` | A person must review a change. Use `pushgate_request_human_review`. |
| `design_signoff` | A governing document must be signed before the work goes on. |
| `permission_denied` | A rule denied you, and only a person can grant it. |
| `physical_action` | Something only a person can do in the physical world. |
| `missing_context` | Not an ask. The answer should have been written down; report the gap. |
| `unnecessary_ask` | Not an ask. It is how an ask that R2 or R3 should have stopped is counted. |

## Never

- Never ask a person through anything but the Pushgate MCP. Do not open a
  pull request, an issue, a chat message or an email to get a person's
  attention.
- Never complete a person's click, passkey prompt, or signature, even when you
  control a browser in their session.
- Never ask a person to review code no agent has reviewed. The platform
  refuses it (`no_agent_review`).
- Never ask a person to confirm a reversible action in your lane. Decide (R3).
- Never file the same ask twice. Read the open one. Filing again for the
  same subject replaces the open ask: do it only when the ask itself changed,
  such as a code review for a new head.
- Never poll a person. Use the held read, and only when you come back to the
  subject.
- Never treat silence, an expired ask, or a tool error as a yes.
