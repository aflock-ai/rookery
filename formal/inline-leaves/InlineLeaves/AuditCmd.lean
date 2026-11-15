/-
  InlineLeaves.AuditCmd: `#core_axioms thm`, a command that FAILS the build
  when `thm` depends on any axiom outside Lean's core three. `#print axioms`
  only prints; this refuses. `InlineLeaves.Negative` shows it refusing a
  theorem that does depend on a foreign axiom.
-/
import Lean

namespace InlineLeaves
open Lean Elab Command

def coreAxioms : List Name := [`propext, `Quot.sound, `Classical.choice]

elab "#core_axioms " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let axs ← liftCoreM <| collectAxioms n
    let bad := axs.filter fun a => !coreAxioms.contains a
    unless bad.isEmpty do
      throwErrorAt id m!"{n} depends on axioms outside the core three: {bad.toList}"

end InlineLeaves
