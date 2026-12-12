/-
  PolicyExceptions.Audit: the exported results and the axioms they rest on.
  Each `#print axioms` sits under `#guard_msgs`, so the build fails when a
  result starts to depend on anything else (a `sorry`, a new axiom, or
  `Lean.ofReduceBool`). Only Lean's core axioms (propext, Quot.sound,
  Classical.choice) appear below. The plain `#print axioms` lines at the end
  repeat them for `jade check formal`, which reads the printed audit.
-/
import PolicyExceptions.Model
import PolicyExceptions.Pusher

open PolicyExceptions

/-- info: 'PolicyExceptions.evaluate_allow_iff' depends on axioms: [propext] -/
#guard_msgs in
#print axioms evaluate_allow_iff

/-- info: 'PolicyExceptions.allow_sound' depends on axioms: [propext] -/
#guard_msgs in
#print axioms allow_sound

/-- info: 'PolicyExceptions.addition_monotone' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms addition_monotone

/-- info: 'PolicyExceptions.addition_cannot_satisfy' does not depend on any axioms -/
#guard_msgs in
#print axioms addition_cannot_satisfy

/-- info: 'PolicyExceptions.no_waiver_no_waive' does not depend on any axioms -/
#guard_msgs in
#print axioms no_waiver_no_waive

/-- info: 'PolicyExceptions.exception_soundness' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms exception_soundness

/-- info: 'PolicyExceptions.exception_step_isolated' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms exception_step_isolated

/-- info: 'PolicyExceptions.exceptions_inert_without_waivers' depends on axioms: [propext] -/
#guard_msgs in
#print axioms exceptions_inert_without_waivers

/-- info: 'PolicyExceptions.non_transfer' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms non_transfer

/-- info: 'PolicyExceptions.held_iff' depends on axioms: [propext] -/
#guard_msgs in
#print axioms held_iff

/-- info: 'PolicyExceptions.held_only_person_steps' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms held_only_person_steps

/-- info: 'PolicyExceptions.incomplete_classes_superset' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms incomplete_classes_superset

/-- info: 'PolicyExceptions.incomplete_never_allows_more' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms incomplete_never_allows_more

/-- info: 'PolicyExceptions.incomplete_never_held' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms incomplete_never_held

/-- info: 'PolicyExceptions.machine_exception_inert' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms machine_exception_inert

/-- info: 'PolicyExceptions.machine_evidence_cannot_satisfy_person_step' depends on axioms: [propext,
 Classical.choice,
 Quot.sound] -/
#guard_msgs in
#print axioms machine_evidence_cannot_satisfy_person_step

/-- info: 'PolicyExceptions.addition_scoped' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms addition_scoped

/-- info: 'PolicyExceptions.exception_ttl_capped' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms exception_ttl_capped

/-- info: 'PolicyExceptions.separation_of_duties' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms separation_of_duties

/-- info: 'PolicyExceptions.waiversPersonOnly_pol' depends on axioms: [propext] -/
#guard_msgs in
#print axioms waiversPersonOnly_pol

-- Pusher-scoped steps (PolicyExceptions/Pusher.lean, policy predicate v0.5).

/-- info: 'PolicyExceptions.Pusher.no_condition_unchanged' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.no_condition_unchanged

/-- info: 'PolicyExceptions.Pusher.missing_pusher_refused' does not depend on any axioms -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.missing_pusher_refused

/-- info: 'PolicyExceptions.Pusher.mem_select' depends on axioms: [propext] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.mem_select

/-- info: 'PolicyExceptions.Pusher.unless_removes_only_that_pusher' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.unless_removes_only_that_pusher

/-- info: 'PolicyExceptions.Pusher.only_keeps_only_that_pusher' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.only_keeps_only_that_pusher

/-- info: 'PolicyExceptions.Pusher.selection_ignores_attestations' does not depend on any axioms -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.selection_ignores_attestations

/-- info: 'PolicyExceptions.Pusher.allow_sound_for_pusher' depends on axioms: [propext] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.allow_sound_for_pusher

/-- info: 'PolicyExceptions.Pusher.allow_rests_on_a_step' depends on axioms: [propext] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.allow_rests_on_a_step

/-- info: 'PolicyExceptions.Pusher.nonVacuous_fixPol' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms PolicyExceptions.Pusher.nonVacuous_fixPol

-- Printed for `jade check formal` (the guards above swallow their own output).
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
#print axioms PolicyExceptions.Pusher.no_condition_unchanged
#print axioms PolicyExceptions.Pusher.missing_pusher_refused
#print axioms PolicyExceptions.Pusher.mem_select
#print axioms PolicyExceptions.Pusher.unless_removes_only_that_pusher
#print axioms PolicyExceptions.Pusher.only_keeps_only_that_pusher
#print axioms PolicyExceptions.Pusher.selection_ignores_attestations
#print axioms PolicyExceptions.Pusher.allow_sound_for_pusher
#print axioms PolicyExceptions.Pusher.allow_rests_on_a_step
#print axioms PolicyExceptions.Pusher.nonVacuous_fixPol
