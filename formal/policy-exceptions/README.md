# Policy additions and exceptions: a Lean 4 model

## For readers new to this

A policy says which signed evidence a change needs before it may land. This model covers two signed inputs that
adjust that, for one change only:

- a **policy addition** (`policy-addition/v0.1`) lets the agent that pushed a change turn on a step the policy
  already has, for example "a person signs the design". It can only add work.
- a **policy exception** (`policy-exception/v0.1`) lets a person the policy names waive one step for one change.

The model proves, among 19 theorems, that an addition can never turn a refusal into an allow; that an exception
does nothing unless the step declares a waiver, the signer is a person that waiver names, the exception is for
this exact head, tree and base, it was signed no later than now, it has not expired and it is inside the
policy's TTL cap; that an exception for
another change does nothing; that an agent can never waive a step; that a change whose list of changed files is
incomplete is refused rather than sent to a person; and that a person is asked only when nothing a machine could
still supply is missing.

**How the proof reaches the code.** The model writes the test table: `PolicyExceptions/Vectors.lean` renders
`vectors/policy-exceptions.json`, 194 cases (every choice within two axes of a base case, over observation, step
evidence, additions, exceptions and the clock), each with the verdict `evaluate` computes. The build fails when
the committed table is stale. The Go engine that reads policy-addition and policy-exception attestations is the
next change; its differential test reads this table. Until then the engine refuses a policy with an additions
menu and gives a waiver no effect, so this is still a specification of the Go code, not a check of it.

**Pusher-scoped steps** (policy predicate v0.5, judge `docs/design/planned/policy-pusher-scoped-steps.md`):
`PolicyExceptions/Pusher.lean` adds `appliesTo.pusher` and `unlessPusher` on top of `evaluate` without changing it or
the table. It proves that a policy with no pusher condition evaluates exactly as before whoever pushed, that one with
a condition and no pusher is refused, that `unlessPusher i` removes a step for `i` only and `appliesTo.pusher i` keeps
it for `i` only, that the steps a pusher takes never depend on the attestations, and that under the authoring rule
(`nonVacuous`) every allow rests on a step the pusher took. The engine change that follows this one
(`attestation/policy/pusher_scope.go`) mirrors each in its Go tests; a generated-table differential is not built yet.

**What it does not cover:** signatures and certificates (a signer's kind, person or machine, is an input the
verifier reads from a certificate), the Rego inside a step, timestamp authorities, git ancestry (the change's
commits are an input list), and who may edit the watchpoints that map paths to classes.

The design is `docs/design/planned/policy-additions-and-exceptions.md` in the judge repository.

## Build

Lean `v4.34.1` (pinned in `lean-toolchain`). Core only, no Mathlib.

```bash
lake build    # model, proofs, worked examples (checked by decide), axiom audit, staleness gate
lake env lean --run PolicyExceptions/Vectors.lean   # regenerate vectors/policy-exceptions.json
```

Every `#print axioms` line in `PolicyExceptions/Audit.lean` sits under `#guard_msgs` with the expected axiom list,
so the build fails if a result comes to rest on anything but Lean's core axioms (`propext`, `Quot.sound`,
`Classical.choice`).

## Files

- `PolicyExceptions/Model.lean`: the types, `evaluate`, the theorems and the worked examples.
- `PolicyExceptions/Pusher.lean`: pusher conditions on steps, their theorems and a worked builder example.
- `PolicyExceptions/Audit.lean`: the axiom audit.
- `PolicyExceptions/Vectors.lean`, `Gate.lean`, `Root.lean`: the test table, its staleness gate, and the
  project-root lookup the gate reads through.
