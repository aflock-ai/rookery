/-
  InlineLeaves.Negative: `#core_axioms` rejects a forbidden dependency.

  A theorem is built that rests on a foreign constant added to the
  environment programmatically (never by a source-level declaration of one),
  and the build asserts that `#core_axioms` raises the error for it and not
  for a clean theorem. If `#core_axioms` stopped refusing, `#guard_msgs`
  would fail this module.
-/
import InlineLeaves.AuditCmd

namespace InlineLeaves.Negative
open Lean Elab Command

run_cmd liftCoreM <| addDecl (Declaration.axiomDecl
  { name := `InlineLeaves.Negative.foreign, levelParams := [], type := mkConst ``False, isUnsafe := false })

theorem rests_on_foreign : False := InlineLeaves.Negative.foreign

theorem clean : 1 + 1 = 2 := rfl

/-- error: InlineLeaves.Negative.rests_on_foreign depends on axioms outside the core three: [InlineLeaves.Negative.foreign] -/
#guard_msgs in
#core_axioms rests_on_foreign

#core_axioms clean

end InlineLeaves.Negative
