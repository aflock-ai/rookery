/-
  PolicyExceptions.Audit: the exported results and the axioms they rest on.
  `lake build` prints each `#print axioms` line; every one must list only
  Lean's core axioms (propext, Quot.sound, Classical.choice). `sorryAx` or
  `Lean.ofReduceBool` in any line fails the audit.
-/
import PolicyExceptions.Model

open PolicyExceptions

#print axioms evaluate_allow_iff
#print axioms allow_sound
#print axioms addition_monotone
#print axioms addition_cannot_satisfy
#print axioms no_waiver_no_waive
#print axioms exception_soundness
#print axioms exception_step_isolated
#print axioms exceptions_inert_without_waivers
#print axioms non_transfer
#print axioms held_iff
#print axioms held_only_person_steps
#print axioms incomplete_classes_superset
#print axioms incomplete_never_allows_more
#print axioms incomplete_never_held
#print axioms machine_exception_inert
#print axioms machine_evidence_cannot_satisfy_person_step
#print axioms addition_scoped
#print axioms exception_ttl_capped
#print axioms separation_of_duties
#print axioms waiversPersonOnly_pol
