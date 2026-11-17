/-
  NonVacuity: a theorem whose hypotheses nothing satisfies proves nothing, and
  Lean accepts it. This module makes the gap a build error, on the elaborated
  environment (fully qualified names, real attributes), not on source text.

  * `@[hypothesis]` marks a predicate theorems take as a hypothesis (an
    assumption bundle, "the CA is honest"). `@[hypothesis negated]` marks one
    theorems assume the NEGATION of ("no collision among these inputs": the
    predicate is `CollidesOn`, theorems take `¬ CollidesOn ...`).
  * `@[conclusion]` marks a `Prop` structure a theorem proves rather than
    assumes.
  * `@[witness H₁ H₂]` marks a theorem as the inhabitation witness of those
    predicates. A witness is a CLOSED proof: its statement has no binders at
    all (no premises, no arguments), and on the spine of `∧`, `∃` and
    `Nonempty` it holds `H a₁ … aₙ` (or `¬ H a₁ … aₙ` for a negated
    hypothesis) with every argument closed (bound variables of an `∃` above it
    are the only variables allowed). Anything else does not witness: `H → H`,
    `(h : H) : H`, `H ∨ True`, `¬¬H`, `(n : Nat) : H n`. Extra conjuncts are
    allowed and are where a witness shows the conclusion is not trivial. It
    must also rest on Lean's core axioms.
  * `lake exe nonvacuity -- Module...` is THE GATE (`NonVacuityMain.lean`).
    It imports every module it is given, so it sees every tagged declaration, and
    fails (exit 1) when, among the constants DEFINED IN the given modules (by defining module,
    never by name prefix), a `@[hypothesis]`
    has no `@[witness]`, a witness is not a closed inhabitation of what it
    witnesses or uses a foreign axiom, a `@[witness]` names something not tagged
    `@[hypothesis]`, or a `Prop` structure carries neither tag; and refuses to
    pass (exit 2) when nothing is tagged at all. `jade check formal` runs it,
    with the module list it enumerates, for EVERY formal Lean project that is
    not on its checked-in exemption list: no project opts in.
  * `#nonvacuity Root` is the same check as an ADVISORY command, for a model's
    own Audit file and this package's self-tests. It is not the gate: it lives
    in editable source, sees only what that file imports, and a `#guard_msgs`
    around it swallows the failure.

  The check proves that a witness exists, is closed and is sound, not that it
  is the right instance; review judges the instance. Every test it makes of a
  type is structural (the head constant and the shape of the spine); none
  looks for a constant "somewhere" in a statement.
-/
import Lean

namespace NonVacuity
open Lean Meta Elab Command

syntax (name := hypothesis) "hypothesis" (ppSpace &"negated")? : attr

/-- The parameter is whether theorems assume the negation of the predicate. -/
initialize hypothesisParam : ParametricAttribute Bool ←
  registerParametricAttribute {
    name := `hypothesis
    descr := "an assumption predicate: needs a @[witness] theorem"
    getParam := fun _ stx => pure !stx[1].isNone
  }

initialize conclusionAttr : TagAttribute ←
  registerTagAttribute `conclusion "a Prop structure a theorem proves, not assumes"

syntax (name := witness) "witness" (ppSpace ident)+ : attr

initialize witnessParam : ParametricAttribute (Array Name) ←
  registerParametricAttribute {
    name := `witness
    descr := "the inhabitation witness of one or more @[hypothesis] predicates"
    getParam := fun _ stx => stx[1].getArgs.mapM fun id => Elab.realizeGlobalConstNoOverloadWithInfo id
  }

def coreAxioms : List Name := [`propext, `Quot.sound, `Classical.choice]

/-- `h` applied to exactly its arity of arguments, each closed: no
metavariables, no loose bound variables, and no free variable other than the
ones an enclosing `∃` bound. -/
def closedApp (h : Name) (bound : Array FVarId) (e : Expr) : MetaM Bool := do
  unless e.getAppFn.isConstOf h do return false
  let arity := (← getConstInfo h).type.getNumHeadForalls
  unless e.getAppNumArgs == arity do return false
  return e.getAppArgs.all fun a =>
    !a.hasMVar && !a.hasLooseBVars && !a.hasAnyFVar (fun id => !bound.contains id)

/-- `e` is a closed inhabitation of `h` (or of `¬ h` when `negated`), on the
spine of `∧`, `∃` and `Nonempty`. The other conjuncts of an `∧` are not looked
at. Nothing is unfolded, so an `abbrev` predicate is still recognised by name. -/
partial def holds (h : Name) (negated : Bool) (bound : Array FVarId) (e : Expr) : MetaM Bool := do
  let args := e.getAppArgs
  match e.getAppFn with
  | .const c _ =>
    if c == ``And && args.size == 2 then
      return (← holds h negated bound args[0]!) || (← holds h negated bound args[1]!)
    else if c == ``Exists && args.size == 2 then
      lambdaTelescope args[1]! fun xs body =>
        holds h negated (bound ++ xs.map (·.fvarId!)) body
    else if c == ``Nonempty && args.size == 1 then
      holds h negated bound args[0]!
    else if negated then
      if c == ``Not && args.size == 1 then closedApp h bound args[0]! else return false
    else
      closedApp h bound e
  | _ => return false

def isPropStructure (env : Environment) (n : Name) (ci : ConstantInfo) : Bool :=
  isStructure env n && (match ci.type.getForallBody with | .sort .zero => true | _ => false)

/-- Every problem with the constants `inScope` selects, and how many
`@[hypothesis]` / `@[conclusion]` declarations there are. -/
def checkWith (inScope : Environment → Name → Bool) : MetaM (Array String × Nat) := do
  let env ← getEnv
  -- a `private` declaration is `_private.<module>.0.<name>`: display the name
  -- the author wrote
  let user (n : Name) : Name := (privateToUserName? n).getD n
  let consts := env.constants.fold (init := #[]) fun acc n ci =>
    if inScope env n then acc.push (n, ci) else acc
  let hasWitness (n : Name) : Bool := !((witnessParam.getParam? env n).getD #[]).isEmpty
  let tagged := consts.foldl (init := 0) fun k (n, _) =>
    if (hypothesisParam.getParam? env n).isSome || conclusionAttr.hasTag env n || hasWitness n
    then k + 1 else k
  let witnessesOf (h : Name) : Array (Name × ConstantInfo) :=
    consts.filter fun (w, _) => ((witnessParam.getParam? env w).getD #[]).contains h
  let mut out : Array String := #[]
  -- (1) every `@[hypothesis]` DEFINED in scope has a witness in scope
  for (n, ci) in consts do
    let nu := user n
    if (hypothesisParam.getParam? env n).isSome then
      if (witnessesOf n).isEmpty then
        out := out.push s!"{nu} is an @[hypothesis] with no @[witness {nu}] theorem"
    else if isPropStructure env n ci && !conclusionAttr.hasTag env n then
      out := out.push s!"{nu} is a Prop structure with neither @[hypothesis] nor @[conclusion]"
  -- (2) every `@[witness]` DEFINED in scope is validated against each of its
  -- targets, wherever the target is defined: a witness for an imported
  -- hypothesis is held to the same shape and axiom rules, and one whose target
  -- is not a hypothesis at all is refused
  for (w, wi) in consts do
    let targets := (witnessParam.getParam? env w).getD #[]
    if targets.isEmpty then continue
    let wu := user w
    for h in targets do
      let hu := user h
      match hypothesisParam.getParam? env h with
      | none =>
        out := out.push s!"{wu} is a @[witness] for {hu}, which is not an @[hypothesis]"
      | some negated =>
        unless wi.isTheorem do
          out := out.push s!"{wu} is a @[witness] for {hu} but is not a theorem"
        if wi.type.isForall then
          out := out.push s!"{wu} is a @[witness] for {hu} but takes hypotheses or arguments; a witness is a closed proof, not an implication"
        else unless (← holds h negated #[] wi.type) do
          let what := if negated then s!"¬ {hu}" else s!"{hu}"
          out := out.push s!"{wu} is a @[witness] for {hu} but its statement is not a closed inhabitation of {what} (through ∧, ∃ and Nonempty only)"
    for ax in (← collectAxioms w) do
      unless coreAxioms.contains ax do
        out := out.push s!"{wu} depends on axioms outside the core three: {ax}"
  return (out.qsort (· < ·), tagged)

/-- THE GATE'S SCOPE: a constant belongs to the package when the module that
DEFINES it is one of `mods`. Never a name prefix: a hypothesis in `namespace
Outside` of a package module is still in the package, and the namespace a
declaration chose says nothing about where it lives. A constant of the module
being elaborated has no module index and is out of scope; the gate imports, so
every constant it looks at has one. -/
def check (mods : Array Name) : MetaM (Array String × Nat) :=
  checkWith fun env n =>
    match env.getModuleIdxFor? n with
    | some i => mods.contains env.header.moduleNames[i]!
    | none => false

/-- ADVISORY scope for in-file self-tests: by name prefix, since the constants
of the file being elaborated have no module yet. Not the gate. -/
def problems (root : Name) : MetaM (Array String) := do
  let user (n : Name) : Name := (privateToUserName? n).getD n
  return (← checkWith fun _ n => root.isPrefixOf (user n)).1

/-- ADVISORY, for a model's own `Audit.lean` and for this package's self-tests.
It is not the gate: it lives in editable source, sees only what that file
imports, and a `#guard_msgs` around it swallows the failure. The gate is the
`nonvacuity` executable (`NonVacuityMain.lean`), which `jade check formal` runs
over every module of the library. -/
elab "#nonvacuity " root:ident : command => do
  let ps ← liftTermElabM <| problems root.getId
  unless ps.isEmpty do
    throwErrorAt root "{"\n".intercalate ps.toList}"

end NonVacuity
