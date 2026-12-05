# Policy additions and exceptions: a Lean 4 model

## For readers new to this

A policy says which signed evidence a change needs before it may land. This model covers two signed inputs that
adjust that, for one change only:

- a **policy addition** (`policy-addition/v0.1`) lets the agent that pushed a change turn on a step the policy
  already has, for example "a person signs the design". It can only add work.
- a **policy exception** (`policy-exception/v0.1`) lets a person the policy names waive one step for one change.

The model proves, among 19 theorems, that an addition can never turn a refusal into an allow; that an exception
does nothing unless the step declares a waiver, the signer is a person that waiver names, the exception is for
this exact head, tree and base, it has not expired and it is inside the policy's TTL cap; that an exception for
another change does nothing; that an agent can never waive a step; that a change whose list of changed files is
incomplete is refused rather than sent to a person; and that a person is asked only when nothing a machine could
still supply is missing.

**How the proof reaches the code: not yet.** The Go types for the three predicates are in
`attestation/policyinput`, and policy v0.4 parses `waiver` and `additions` (`attestation/policy/waiver.go`), but
the engine does not read the attestations yet: it refuses a policy with additions and gives a waiver no effect.
The next step is the evaluation in `Verify` with Go tests generated from this model, so the model and the code
are held equal on every run. Until then this is a specification, not a check of the Go code.

**What it does not cover:** signatures and certificates (a signer's kind, person or machine, is an input the
verifier reads from a certificate), the Rego inside a step, timestamp authorities, git ancestry (the change's
commits are an input list), and who may edit the watchpoints that map paths to classes.

The design is `docs/design/planned/policy-additions-and-exceptions.md` in the judge repository.

## Build

Lean `v4.34.1` (pinned in `lean-toolchain`). Core only, no Mathlib.

```bash
lake build    # model, proofs, worked examples (checked by decide), axiom audit
```

Every `#print axioms` line in `PolicyExceptions/Audit.lean` must list only Lean's core axioms (`propext`,
`Quot.sound`, `Classical.choice`).

## Files

- `PolicyExceptions/Model.lean`: the types, `evaluate`, the theorems and the worked examples.
- `PolicyExceptions/Audit.lean`: the axiom audit.
