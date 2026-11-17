/-
  CilockPolicy.NonVacuity: the audited theorems with a hypothesis beyond plain
  data are not vacuous.

  `policy_sound`: a policy with a Fulcio-like root and a TSA, evidence signed
  by a certificate and stamped by that TSA, a passing verify, and the
  Assumptions bundle holding on that evidence, all at once.

  `order_independent` (`RegoPermInvariant`), `hardening_monotone` and
  `sigFresh_monotone` / `slsa_monotone` (`Monotone`, `MonotoneTs`),
  `flood_resistant` (`Junk`): each hypothesis holds of a concrete policy and
  evidence on which the verdict is `true`, so the theorem says something
  there.
-/
import CilockPolicy.TrustCounterexamples
import CilockPolicy.TrustProofs
import CilockPolicy.Order
import CilockPolicy.LinkingOptions
import NonVacuity

namespace CilockPolicy.NonVacuity
open CilockPolicy CilockPolicy.Fixtures CilockPolicy.TrustCounterexamples

/-- `certB` (functionary `fB`), stamped by the policy TSA at 5: inside the
    certificate's window [0, 100] and before the clock (10). -/
def goodEnv : Envelope := env "good" (coll "build") [⟨.cert certB, true, [⟨"tsa", true, 5⟩]⟩]

/-- The same policy `timestamp_after_expiry_passes` uses: a root, a TSA. -/
theorem certificate_policy_passes :
    latePol.tsas ≠ [] ∧ verifyFixed rego regoExt .enforce latePol opts [goodEnv] = true := by
  decide

/-- The bundle holds on that evidence. The world predicates are taken as
    true; the point is that no hypothesis contradicts the configured TSA, which
    the previous, unscoped `tsaNotFuture` did. -/
def goodAssumptions : Assumptions latePol opts [goodEnv] where
  signed _ _ := True
  existedAt _ _ := True
  vouches _ _ := True
  sigUnforgeable _ _ _ _ _ := trivial
  tsaHonest _ _ _ _ _ _ _ _ := trivial
  tsaNotFuture := by decide
  caHonest _ _ _ _ _ _ _ _ _ := trivial

/-- Why the hypotheses range over the evidence: stated over every
    constructible signature, TsaNotFuture is false for any policy with a TSA
    (build a token one tick after the clock), so a bundle carrying it could
    never be built and `policy_sound` would hold vacuously. -/
theorem unscoped_tsaNotFuture_refuted :
    ¬ ∀ (s : Sig) (t : TsToken), t ∈ s.tokens → t.ok = true →
      latePol.tsas.contains t.tsa = true → t.time ≤ opts.now := fun h =>
  absurd (h ⟨.key "k", true, [⟨"tsa", true, 11⟩]⟩ ⟨"tsa", true, 11⟩ (by simp) rfl (by decide))
    (by decide)

/-- `policy_sound`'s hypotheses are jointly satisfiable for a certificate
    policy with a TSA, so its conclusion is not vacuously true there. -/
@[witness Assumptions] theorem assumptions_inhabited :
    ∃ E, latePol.tsas ≠ [] ∧ verifyFixed rego regoExt .enforce latePol opts E = true ∧
      Nonempty (Assumptions latePol opts E) :=
  ⟨[goodEnv], certificate_policy_passes.1, certificate_policy_passes.2, ⟨goodAssumptions⟩⟩

/-! ## The shape hypotheses of the order, monotonicity and flood theorems -/

/-- A one-step policy with no cross-step edge, no external, no timestamp
    constraint and no fan-out cap, and evidence that passes it. -/
def monoPol : Policy := basePolicy [step "build"]
def monoEnv : Envelope := env "good" (coll "build")
/-- Evidence no step authorizes: named for a step the policy does not have. -/
def junkEnv : Envelope := env "junk" (coll "other")

theorem monoPol_passes :
    verifyAsBuilt rego regoExt .enforce monoPol opts [monoEnv] = true := by decide

/-- The fixture Rego reads `input.steps` only through `any`, so it is blind
    to the order of each list: `RegoPermInvariant` is satisfiable by a Rego
    that reads its context, not only by a constant. -/
@[witness RegoPermInvariant] theorem rego_permInvariant_inhabited : RegoPermInvariant rego := by
  intro g a c c' ⟨_, hs⟩
  have key : ∀ (l l' : List (String × List Collection)),
      SimL (fun (x y : String × List Collection) => x.1 = y.1 ∧ x.2.Perm y.2) l l' →
      l.any (fun d => d.1 == "scan" && d.2.any fun c => c.attestors.any (·.type == "clean")) =
      l'.any (fun d => d.1 == "scan" && d.2.any fun c => c.attestors.any (·.type == "clean")) := by
    intro l
    induction l with
    | nil => intro l' h; cases l' with
      | nil => rfl
      | cons _ _ => exact absurd h id
    | cons x xs ih => intro l' h; cases l' with
      | nil => exact absurd h id
      | cons y ys =>
        obtain ⟨⟨hk, hp⟩, hr⟩ := h
        simp only [List.any_cons, hk, hp.any_eq, ih ys hr]
  simp only [Fixtures.rego, key _ _ hs]

/-- `order_independent` on evidence where order is visible: two orders of the
    same evidence, one of them junk, the same passing verdict. -/
theorem order_independent_inhabited :
    ∃ E E' : List Envelope, E.Perm E' ∧ E ≠ E' ∧
      verifyFixed rego regoExt .enforce monoPol opts E = true ∧
      verifyFixed rego regoExt .enforce monoPol opts E' = true :=
  ⟨[monoEnv, junkEnv], [junkEnv, monoEnv], List.Perm.swap _ _ _, by decide,
    by decide, order_independent_check⟩
where
  order_independent_check : verifyFixed rego regoExt .enforce monoPol opts [junkEnv, monoEnv] = true :=
    (order_independent rego_permInvariant_inhabited regoExt .enforce monoPol opts
      (List.Perm.swap _ _ _)) ▸ (by decide)

/-- `hardening_monotone`, `sigFresh_monotone` and `slsa_monotone` hold their
    shape hypotheses of a policy the verdict passes under the stricter
    setting, so the weaker setting passing is a conclusion, not a vacuity. -/
@[witness Monotone MonotoneTs] theorem monotone_inhabited :
    Monotone monoPol opts ∧ MonotoneTs monoPol opts ∧ Hardening.le .warn .enforce ∧
      verifyAsBuilt rego regoExt .enforce monoPol opts [monoEnv] = true ∧
      verifyAsBuilt rego regoExt .warn monoPol opts [monoEnv] = true := by
  have hm : Monotone monoPol opts := by unfold Monotone NoAttFrom; decide
  have hle : Hardening.le .warn .enforce := by
    unfold Hardening.le Hardening.warn Hardening.enforce; decide
  exact ⟨hm, ⟨hm.1, fun s hs => (hm.2.1 s hs).1, hm.2.2⟩, hle, monoPol_passes,
    hardening_monotone hle hm monoPol_passes⟩

/-- `flood_resistant_asBuilt`: junk is a non-empty list that really is junk to
    this policy, and the verdict on the flooded evidence is the passing
    verdict of the clean evidence. -/
@[witness Junk] theorem flood_inhabited :
    Junk .enforce monoPol opts junkEnv ∧
      verifyAsBuilt rego regoExt .enforce monoPol opts ([monoEnv] ++ [junkEnv]) = true := by
  refine ⟨by unfold Junk; decide, ?_⟩
  rw [flood_resistant_asBuilt rego regoExt .enforce monoPol opts [monoEnv] [junkEnv]
    (by intro j hj; simp only [List.mem_singleton] at hj; subst hj; unfold Junk; decide)]
  exact monoPol_passes

end CilockPolicy.NonVacuity
