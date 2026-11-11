/-
  CilockPolicy.TypeEqv: the gate matches an attestor to a required type
  across the engine's spelling classes (`attestation.EquivalentTypes`), and
  only across them.

  The relation is an input (`Options.typeEqv`), not a copy of the engine's
  alias tables: the differential test (`formal_diff_test.go`) computes it from
  the engine's own `EquivalentTypes` and hands it to the model, so the table is
  never hand-mirrored here. What the model states is how the gate reads it.
-/
import CilockPolicy.Verify

namespace CilockPolicy

/-- With no spelling classes the gate is the exact-type gate it was before. -/
theorem typeMeets_nil {o : Options} (h : o.typeEqv = []) (a r : String) :
    typeMeets o a r = (a == r) := by
  simp [typeMeets, h]

/-- An attestor always meets a requirement for its own type. -/
theorem typeMeets_refl (o : Options) (a : String) : typeMeets o a a = true := by
  simp [typeMeets]

/-- An attestor meets a requirement for another type only through a declared
    pair: no spelling outside the relation joins the class. -/
theorem typeMeets_sound {o : Options} {a r : String} (h : typeMeets o a r = true) (hne : a ≠ r) :
    (a, r) ∈ o.typeEqv := by
  simp only [typeMeets, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with h | h
  · exact absurd h hne
  · simpa using h

/-! ## Traces over the engine's real spellings -/

def jenkinsW : String := "https://witness.dev/attestations/jenkins/v0.1"
def jenkinsA : String := "https://aflock.ai/attestations/jenkins/v0.1"
def credLeak1 : String := "https://aflock.ai/attestations/cred-leak/v0.1"
def credLeak2 : String := "https://aflock.ai/attestations/cred-leak/v0.2"

/-- The pairs `EquivalentTypes` yields over these four types (attestor type,
    spelling it also registers under). cred-leak/v0.2 upgrades v0.1, so a v0.2
    attestor reads as v0.1 and never the reverse (`upgradedTypes`). The list
    omits secretscan spellings that the cred-leak classes also carry; they do
    not bear on these traces. -/
def eqvOpts : Options :=
  { now := 0, seeds := [],
    typeEqv := [(jenkinsW, jenkinsA), (jenkinsA, jenkinsW), (credLeak2, credLeak1)] }

/-- A witness.dev attestor meets an aflock.ai requirement, and the reverse. -/
theorem legacy_spelling_meets :
    typeMeets eqvOpts jenkinsW jenkinsA = true ∧ typeMeets eqvOpts jenkinsA jenkinsW = true := by
  decide

/-- The upgrade is one way: v0.2 evidence meets a v0.1 requirement; v0.1
    evidence does not meet a v0.2 requirement. -/
theorem upgrade_one_way :
    typeMeets eqvOpts credLeak2 credLeak1 = true ∧ typeMeets eqvOpts credLeak1 credLeak2 = false := by
  decide

/-- Without the relation the exact gate refuses the legacy spelling: this is
    the engine behaviour the model missed before typeEqv. -/
theorem exact_gate_refuses_legacy :
    typeMeets { now := 0, seeds := [] } jenkinsW jenkinsA = false := by
  decide

end CilockPolicy
