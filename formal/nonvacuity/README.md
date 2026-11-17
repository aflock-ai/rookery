# nonvacuity: a build error for theorems that prove nothing

A theorem whose hypotheses nothing satisfies is true and useless, and Lean
accepts it. Two models shipped that shape (the VSA `unforgeable` assumption, and
inline-leaves' `¬ Collision H` over a 32-byte hash). This package makes the gap a
build error, on the elaborated environment, by fully qualified name.

| attribute / command | meaning |
|---|---|
| `@[hypothesis]` | this predicate is something theorems take as a hypothesis (an assumption bundle, "the CA is honest") |
| `@[hypothesis negated]` | theorems assume the negation (`¬ CollidesOn H S`): the witness proves `¬ H ...` |
| `@[conclusion]` | this `Prop` structure is proved by theorems, not assumed |
| `@[witness H₁ H₂]` | this theorem is a CLOSED proof that `H₁` and `H₂` hold on an instance: no binders at all, and on the spine of `∧`, `∃`, `Nonempty` it holds `H a…` with closed arguments. It must rest on core axioms only |
| `lake exe nonvacuity -- Module…` | THE GATE. Imports every module it is given and checks the constants DEFINED IN them (by defining module, never by name prefix): a hypothesis defined there with no witness there, EVERY witness defined there (against its target hypothesis wherever that is defined, imported ones included) that is not a closed inhabitation or uses a foreign axiom, a `@[witness]` naming an untagged predicate, a `Prop` structure with neither tag. Exit 1 = a problem, exit 2 = it could not run or nothing is tagged |
| `#nonvacuity Root` | the same check as an ADVISORY command (this package's self-tests, a model's own Audit file). Not the gate: it sees only what its file imports, selects by name prefix and `#guard_msgs` swallows its failure |

**No project opts in.** `jade check formal` runs the executable over EVERY formal
Lean project, with the module list it enumerates (every built module; an
executable's entry point, a module that defines `main`, and a module importing
one run each on their own, since two `main`s cannot share an import), and trusts only the exit status
(`jade/cmd/check_formal_nonvacuity.go`). A project that is neither wired (a
`[[require]]` of `nonvacuity`, read with a real TOML parser; any read or parse
error fails) nor on the checked-in exemption list
(`jade/cmd/formal_nonvacuity_exempt.txt`, a reason per line) fails. The list is
a backlog that only shrinks: `TestFormalNonvacuityExemptions` pins the count and
fails on a stale entry or a wired project still listed. A covered project that
tags nothing fails too (a stripped tag).

What no tool can know is an assumption predicate nobody tagged: `Prop`
structures of a covered project must carry a tag, plain definitions cannot be
forced to.

Why closed, and why structural: a check that looks for the predicate "somewhere
in the statement" accepts `(h : H) : H`, `H ∨ True`, `H → H`, `¬¬H`, `(n : Nat) :
H n`, none of which shows `H` can hold. The test is the head constant and the
spine, never an occurrence. Extra conjuncts are allowed (that is where a witness
shows the conclusion is not trivial). The check looks at constants under `Root`
only, so run it with the project's library name.

`NonVacuity/Negative.lean` pins each refusal with `#guard_msgs` (same-line doc comment, two namespaces sharing a short name, a name
mentioned by `#check` but not registered, a missing witness, `(h : H) : H`,
`H → H`, `H ∨ True`, `¬¬H`, `H ∧ False → H`, a data binder, a wrong-polarity
witness, a partial application, a witness for an untagged predicate, an
untagged `Prop` structure, a foreign axiom), so the build fails if the check stops refusing.

Use it from a project: `[[require]] name = "nonvacuity" path = "../nonvacuity"`,
`import NonVacuity`, tag the predicates, write the witnesses. Nothing else: the
gate is not in the project's source.

What it does not do: judge that a witness is the right instance. A witness that
proves the predicate on a degenerate instance passes. Review reads the instance.
