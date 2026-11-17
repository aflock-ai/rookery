/-
  NvTest: the check refuses what it must, and passes what it should.

  Each rejection is pinned with `#guard_msgs`, so if `#nonvacuity` stopped
  refusing, this module would stop building. The cases are the holes found in a
  text-scanning predecessor of this check: a doc comment on the same line as the
  declaration, two namespaces whose witnesses share a short name, a name that is
  only mentioned (`#check`) and not registered, a missing witness, a witness
  that assumes the predicate, a foreign axiom.
-/
import NonVacuity

namespace NvTest
open Lean Elab Command

/-! ### No witness -/
namespace Missing
@[hypothesis] def H : Prop := True
end Missing
/-- error: NvTest.Missing.H is an @[hypothesis] with no @[witness NvTest.Missing.H] theorem -/
#guard_msgs in
#nonvacuity NvTest.Missing

/-! ### A theorem named like a witness and mentioned by `#check`, but not registered -/
namespace CheckOnly
@[hypothesis] def H : Prop := True
theorem h_inhabited : H := trivial
#guard_msgs (drop info) in
#check h_inhabited
end CheckOnly
/-- error: NvTest.CheckOnly.H is an @[hypothesis] with no @[witness NvTest.CheckOnly.H] theorem -/
#guard_msgs in
#nonvacuity NvTest.CheckOnly

/-! ### Two namespaces, one short name: B's witness does not satisfy A -/
namespace Collide
namespace A
@[hypothesis] def H : Prop := True
end A
namespace B
@[hypothesis] def H : Prop := True
@[witness H] theorem h_inhabited : H := trivial
end B
end Collide
/-- error: NvTest.Collide.A.H is an @[hypothesis] with no @[witness NvTest.Collide.A.H] theorem -/
#guard_msgs in
#nonvacuity NvTest.Collide

/-! ### Witnesses that are not closed inhabitations -/
namespace Assumes
@[hypothesis] def H : Prop := True
@[witness H] theorem fake_inhabited (h : H) : H := h
end Assumes
/-- error: NvTest.Assumes.fake_inhabited is a @[witness] for NvTest.Assumes.H but takes hypotheses or arguments; a witness is a closed proof, not an implication -/
#guard_msgs in
#nonvacuity NvTest.Assumes

namespace Implies
@[hypothesis] def H : Prop := True
@[witness H] theorem imp_inhabited : H → H := id
end Implies
/-- error: NvTest.Implies.imp_inhabited is a @[witness] for NvTest.Implies.H but takes hypotheses or arguments; a witness is a closed proof, not an implication -/
#guard_msgs in
#nonvacuity NvTest.Implies

namespace Disjunct
@[hypothesis] def H : Prop := True
@[witness H] theorem or_inhabited : H ∨ True := Or.inr trivial
end Disjunct
/-- error: NvTest.Disjunct.or_inhabited is a @[witness] for NvTest.Disjunct.H but its statement is not a closed inhabitation of NvTest.Disjunct.H (through ∧, ∃ and Nonempty only) -/
#guard_msgs in
#nonvacuity NvTest.Disjunct

namespace DoubleNeg
@[hypothesis] def H : Prop := True
@[witness H] theorem nn_inhabited : ¬¬H := fun h => h trivial
end DoubleNeg
/-- error: NvTest.DoubleNeg.nn_inhabited is a @[witness] for NvTest.DoubleNeg.H but its statement is not a closed inhabitation of NvTest.DoubleNeg.H (through ∧, ∃ and Nonempty only) -/
#guard_msgs in
#nonvacuity NvTest.DoubleNeg

namespace FalsePremise
@[hypothesis] def H : Prop := True
@[witness H] theorem fp_inhabited : H ∧ False → H := fun h => h.1
end FalsePremise
/-- error: NvTest.FalsePremise.fp_inhabited is a @[witness] for NvTest.FalsePremise.H but takes hypotheses or arguments; a witness is a closed proof, not an implication -/
#guard_msgs in
#nonvacuity NvTest.FalsePremise

namespace DataBinder
@[hypothesis] def H (n : Nat) : Prop := n = n
@[witness H] theorem db_inhabited (n : Nat) : H n := rfl
end DataBinder
/-- error: NvTest.DataBinder.db_inhabited is a @[witness] for NvTest.DataBinder.H but takes hypotheses or arguments; a witness is a closed proof, not an implication -/
#guard_msgs in
#nonvacuity NvTest.DataBinder

namespace OpenArg
@[hypothesis] def H (n : Nat) : Prop := n = n
@[witness H] theorem oa_inhabited : ∀ n, H n := fun _ => rfl
end OpenArg
/-- error: NvTest.OpenArg.oa_inhabited is a @[witness] for NvTest.OpenArg.H but takes hypotheses or arguments; a witness is a closed proof, not an implication -/
#guard_msgs in
#nonvacuity NvTest.OpenArg

namespace WrongPolarity
@[hypothesis negated] def C (n : Nat) : Prop := n = 1
@[witness C] theorem wp_inhabited : C 1 := rfl
end WrongPolarity
/-- error: NvTest.WrongPolarity.wp_inhabited is a @[witness] for NvTest.WrongPolarity.C but its statement is not a closed inhabitation of ¬ NvTest.WrongPolarity.C (through ∧, ∃ and Nonempty only) -/
#guard_msgs in
#nonvacuity NvTest.WrongPolarity

namespace PartialArity
@[hypothesis] def H (n : Nat) : Prop := n = n
@[witness H] theorem pa_inhabited : H = H := rfl
end PartialArity
/-- error: NvTest.PartialArity.pa_inhabited is a @[witness] for NvTest.PartialArity.H but its statement is not a closed inhabitation of NvTest.PartialArity.H (through ∧, ∃ and Nonempty only) -/
#guard_msgs in
#nonvacuity NvTest.PartialArity

/-! ### A witness for something that is not an @[hypothesis] -/
namespace Untagged
def H : Prop := True
@[hypothesis] def K : Prop := True
@[witness K H] theorem kh_inhabited : K ∧ H := ⟨trivial, trivial⟩
end Untagged
/-- error: NvTest.Untagged.kh_inhabited is a @[witness] for NvTest.Untagged.H, which is not an @[hypothesis] -/
#guard_msgs in
#nonvacuity NvTest.Untagged

/-! ### `private` does not hide a hypothesis from the check -/
namespace Priv
@[hypothesis] private def H : Prop := True
end Priv
/-- error: NvTest.Priv.H is an @[hypothesis] with no @[witness NvTest.Priv.H] theorem -/
#guard_msgs in
#nonvacuity NvTest.Priv

/-! ### A Prop structure with neither tag -/
namespace Bare
structure Bundle (n : Nat) : Prop where
  ok : n = 0
end Bare
/-- error: NvTest.Bare.Bundle is a Prop structure with neither @[hypothesis] nor @[conclusion] -/
#guard_msgs in
#nonvacuity NvTest.Bare

/-! ### A witness that rests on a foreign axiom, added to the environment
programmatically so the source holds no `axiom` declaration -/
namespace Foreign
run_cmd liftCoreM <| addDecl (Declaration.axiomDecl
  { name := `NvTest.Foreign.ax, levelParams := [], type := mkConst ``False, isUnsafe := false })
@[hypothesis] def H : Prop := False
@[witness H] theorem h_inhabited : H := NvTest.Foreign.ax.elim
end Foreign
/-- error: NvTest.Foreign.h_inhabited depends on axioms outside the core three: NvTest.Foreign.ax -/
#guard_msgs in
#nonvacuity NvTest.Foreign

end NvTest
