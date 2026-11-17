/-
  CilockPolicy.Audit: every headline result and the axioms it rests on.
  `lake build` prints one `#print axioms` line per theorem; each must list only
  Lean's core axioms (propext, Quot.sound, Classical.choice). `sorryAx` or
  `Lean.ofReduceBool` in any line fails the Lean model gate.
-/
import CilockPolicy.Launder
import CilockPolicy.TrustCounterexamples
import CilockPolicy.LinkingCounterexamples
import CilockPolicy.Order
import CilockPolicy.Holdout
import CilockPolicy.BoundProof
import CilockPolicy.NonVacuity
import CilockPolicy.Draft
import CilockPolicy.TypeEqv
import CilockPolicy.CommitSpelling
import CilockPolicy.SignerFreshness
import CilockPolicy.SlsaProofs
import CilockPolicy.AuditCmd
import CilockPolicy.Negative

namespace CilockPolicy

-- Theorem 1 / exported
#print axioms verifyFixed_spec
#print axioms policy_sound
#print axioms policy_sound_observed
#print axioms assumptions_iff_tsaNotFuture
#print axioms typeMeets_nil
#print axioms typeMeets_sound
#print axioms legacy_spelling_meets
#print axioms upgrade_one_way
#print axioms exact_gate_refuses_legacy
#print axioms CommitSpelling.witness_git_binds
#print axioms CommitSpelling.witness_git_other_commit_refuses
#print axioms CommitSpelling.future_git_is_not_git
#print axioms CommitSpelling.exact_reading_refuses_witness_git
#print axioms NonVacuity.assumptions_inhabited
#print axioms NonVacuity.unscoped_tsaNotFuture_refuted
#print axioms NonVacuity.rego_permInvariant_inhabited
#print axioms NonVacuity.order_independent_inhabited
#print axioms NonVacuity.monotone_inhabited
#print axioms NonVacuity.flood_inhabited
-- Theorem 2
#print axioms no_cross_step
-- Theorem 3 / L1
#print axioms anchor_sound
-- Theorem 4
#print axioms expired_fails_fixed
#print axioms expired_fails_asBuilt
#print axioms untrusted_never_triaged
#print axioms unknown_key_no_verifier
-- Theorem 5 / L5
#print axioms attestationsFrom_wellFounded
#print axioms prune_fixed
#print axioms prune_keep
-- Theorem 6
#print axioms order_independent
-- Theorem 7 / L6
#print axioms flood_resistant
#print axioms flood_resistant_asBuilt
-- L3
#print axioms no_laundering
-- V1, V2
#print axioms listOk_nonvacuous
#print axioms listOk_empty_needs_pin
#print axioms fValidate_enforce
#print axioms fValidate_mono
#print axioms triage_mono
#print axioms hardening_monotone
-- V3, V4, V5, V6
#print axioms commit_bound
#print axioms external_commit_bound
#print axioms about_irrelevant
#print axioms about_needs_v02
#print axioms lazy_eq_eager
#print axioms LinkingCounterexamples.requireAll_consumes
-- V7
#print axioms timestamp_sound
#print axioms verifier_times_tsa
#print axioms meetsMin_sound
#print axioms absent_never_meets
#print axioms repeated_never_meets
#print axioms unknown_min_never_meets
#print axioms ccCheck_min_assurance
#print axioms assurance_examples
#print axioms policy_signer_min_assurance
#print axioms triage_skew_irrelevant
-- V8: EnforceTimestampSignerFreshness
#print axioms SignerFreshness.triage_needs_fresh_cert
#print axioms SignerFreshness.retimestamp_refused
#print axioms SignerFreshness.retimestamp_refused_expired
#print axioms SignerFreshness.retimestamp_refused_notBefore
#print axioms SignerFreshness.raw_key_refused
#print axioms SignerFreshness.sigFresh_triage_mono
#print axioms SignerFreshness.sigFresh_monotone
#print axioms SignerFreshness.restamp_flag_decides
#print axioms SignerFreshness.keyless_passes_flagged
#print axioms SignerFreshness.raw_key_flag_decides
#print axioms SignerFreshness.restamp_refused_by_theorem
#print axioms SignerFreshness.skew_boundary
-- Counterexamples (kernel-decided traces)
#print axioms Launder.control_fails
#print axioms Launder.flooded_passes
#print axioms Launder.scanClean_pruned
#print axioms Launder.fixed_flooded_fails
#print axioms TrustCounterexamples.v1_all_star_admits_anyone
#print axioms TrustCounterexamples.r3_181_off_admits
#print axioms TrustCounterexamples.r3_181_on_refuses
#print axioms TrustCounterexamples.r3_184_off_admits
#print axioms TrustCounterexamples.r3_184_on_refuses
#print axioms TrustCounterexamples.v2_timestamp_counterexample
#print axioms TrustCounterexamples.timestamp_after_expiry_passes
#print axioms TrustCounterexamples.ref_pin_refuses_injection
#print axioms LinkingCounterexamples.l2_algorithm_label_compared
#print axioms LinkingCounterexamples.l4_backref_not_followed
#print axioms LinkingCounterexamples.failed_records_irrelevant
#print axioms LinkingCounterexamples.failed_record_denies_like_omission
#print axioms LinkingCounterexamples.v6_untracked_material
#print axioms LinkingCounterexamples.v6_overlap_not_allowed
#print axioms LinkingCounterexamples.v6_re2_grammar
#print axioms LinkingCounterexamples.GitSubject.null_oid_not_matchable
#print axioms LinkingCounterexamples.GitSubject.commit_forms_matchable
#print axioms LinkingCounterexamples.GitSubject.commit_forms_refused
#print axioms LinkingCounterexamples.fanout_flood_flips
#print axioms LinkingCounterexamples.fanout_untyped_not_counted
#print axioms LinkingCounterexamples.l5_artifact_cycle_passes
#print axioms LinkingCounterexamples.l5_oscillation_fails_closed
-- #9813 fix: round bound (1c49f05539)
#print axioms fix9813_converges
#print axioms verifyFix9813_eq_verifyFixed
#print axioms jointFixed_unique
#print axioms bound_counterexample_validators
#print axioms bound_scope_gap
#print axioms Bound9813.m2_passes
#print axioms Bound9813.m3_refused
#print axioms Bound9813.m3_converges_later
-- Holdout
#print axioms Holdout.dr_prediction
#print axioms Holdout.release_prediction
#print axioms Holdout.release_prediction_after_9866
#print axioms Holdout.shm_prediction
-- Draft (the authoring validator, not verify)
#print axioms Draft.slot_member_reported
#print axioms Draft.slot_element_reported
#print axioms Draft.slot_string_iff

-- SLSA provenance (#9827) composed into the verdict (Slsa.lean, SlsaProofs.lean)
#print axioms slsaOk_mono
#print axioms stepSlsaOk_mono
#print axioms extSlsaOk_mono
#print axioms validFunctionaries_mono
#print axioms SlsaProofs.slsaOk_backed
#print axioms SlsaProofs.validFunctionaries_admitted
#print axioms SlsaProofs.stepSlsaOk_backed
#print axioms SlsaProofs.extSlsaOk_backed
#print axioms SlsaProofs.slsa_sound
#print axioms SlsaProofs.legacy_refused
#print axioms SlsaProofs.legacy_never_survives
#print axioms SlsaProofs.slsa_ignores_requirements
#print axioms SlsaProofs.keys_back_nothing
#print axioms SlsaProofs.key_signed_claim_refused
#print axioms SlsaProofs.node_inexact_refused
#print axioms SlsaProofs.passedFor_slsa_mono
#print axioms SlsaProofs.extPassed_slsa_mono
#print axioms SlsaProofs.externalOk_slsa_mono
#print axioms SlsaProofs.phaseFrom_slsa_mono
#print axioms SlsaProofs.prune_slsa
#print axioms SlsaProofs.slsa_monotone
#print axioms SlsaProofs.provenance_backed_passes
#print axioms SlsaProofs.provenance_unbacked_refused
#print axioms SlsaProofs.slsa_check_decides
#print axioms SlsaProofs.legacy_trace_refused
#print axioms SlsaProofs.unmatched_signer_does_not_back
#print axioms SlsaProofs.key_signed_claim_trace
#print axioms SlsaProofs.node_trace
#print axioms SlsaProofs.unreadable_builders_refused
#print axioms SlsaProofs.external_trace
#print axioms SlsaProofs.external_legacy_trace
#print axioms SlsaProofs.external_optional_refused
#print axioms survivor_admitted

-- Every theorem above must rest on Lean's core three axioms: `#core_axioms` fails the build
-- otherwise (AuditCmd.lean; Negative.lean shows it refusing a foreign axiom).
#core_axioms verifyFixed_spec
  policy_sound
  policy_sound_observed
  assumptions_iff_tsaNotFuture
  typeMeets_nil
  typeMeets_sound
  legacy_spelling_meets
  upgrade_one_way
  exact_gate_refuses_legacy
  CommitSpelling.witness_git_binds
  CommitSpelling.witness_git_other_commit_refuses
  CommitSpelling.future_git_is_not_git
  CommitSpelling.exact_reading_refuses_witness_git
  NonVacuity.assumptions_inhabited
  NonVacuity.unscoped_tsaNotFuture_refuted
  NonVacuity.rego_permInvariant_inhabited
  NonVacuity.order_independent_inhabited
  NonVacuity.monotone_inhabited
  NonVacuity.flood_inhabited
  no_cross_step
  anchor_sound
  expired_fails_fixed
  expired_fails_asBuilt
  untrusted_never_triaged
  unknown_key_no_verifier
  attestationsFrom_wellFounded
  prune_fixed
  prune_keep
  order_independent
  flood_resistant
  flood_resistant_asBuilt
  no_laundering
  listOk_nonvacuous
  listOk_empty_needs_pin
  fValidate_enforce
  fValidate_mono
  triage_mono
  hardening_monotone
  commit_bound
  external_commit_bound
  about_irrelevant
  about_needs_v02
  lazy_eq_eager
  LinkingCounterexamples.requireAll_consumes
  timestamp_sound
  verifier_times_tsa
  meetsMin_sound
  absent_never_meets
  repeated_never_meets
  unknown_min_never_meets
  ccCheck_min_assurance
  assurance_examples
  policy_signer_min_assurance
  triage_skew_irrelevant
  SignerFreshness.triage_needs_fresh_cert
  SignerFreshness.retimestamp_refused
  SignerFreshness.retimestamp_refused_expired
  SignerFreshness.retimestamp_refused_notBefore
  SignerFreshness.raw_key_refused
  SignerFreshness.sigFresh_triage_mono
  SignerFreshness.sigFresh_monotone
  SignerFreshness.restamp_flag_decides
  SignerFreshness.keyless_passes_flagged
  SignerFreshness.raw_key_flag_decides
  SignerFreshness.restamp_refused_by_theorem
  SignerFreshness.skew_boundary
  Launder.control_fails
  Launder.flooded_passes
  Launder.scanClean_pruned
  Launder.fixed_flooded_fails
  TrustCounterexamples.v1_all_star_admits_anyone
  TrustCounterexamples.r3_181_off_admits
  TrustCounterexamples.r3_181_on_refuses
  TrustCounterexamples.r3_184_off_admits
  TrustCounterexamples.r3_184_on_refuses
  TrustCounterexamples.v2_timestamp_counterexample
  TrustCounterexamples.timestamp_after_expiry_passes
  TrustCounterexamples.ref_pin_refuses_injection
  LinkingCounterexamples.l2_algorithm_label_compared
  LinkingCounterexamples.l4_backref_not_followed
  LinkingCounterexamples.failed_records_irrelevant
  LinkingCounterexamples.failed_record_denies_like_omission
  LinkingCounterexamples.v6_untracked_material
  LinkingCounterexamples.v6_overlap_not_allowed
  LinkingCounterexamples.v6_re2_grammar
  LinkingCounterexamples.GitSubject.null_oid_not_matchable
  LinkingCounterexamples.GitSubject.commit_forms_matchable
  LinkingCounterexamples.GitSubject.commit_forms_refused
  LinkingCounterexamples.fanout_flood_flips
  LinkingCounterexamples.fanout_untyped_not_counted
  LinkingCounterexamples.l5_artifact_cycle_passes
  LinkingCounterexamples.l5_oscillation_fails_closed
  fix9813_converges
  verifyFix9813_eq_verifyFixed
  jointFixed_unique
  bound_counterexample_validators
  bound_scope_gap
  Bound9813.m2_passes
  Bound9813.m3_refused
  Bound9813.m3_converges_later
  Holdout.dr_prediction
  Holdout.release_prediction
  Holdout.release_prediction_after_9866
  Holdout.shm_prediction
  Draft.slot_member_reported
  Draft.slot_element_reported
  Draft.slot_string_iff
  slsaOk_mono
  stepSlsaOk_mono
  extSlsaOk_mono
  validFunctionaries_mono
  SlsaProofs.slsaOk_backed
  SlsaProofs.validFunctionaries_admitted
  SlsaProofs.stepSlsaOk_backed
  SlsaProofs.extSlsaOk_backed
  SlsaProofs.slsa_sound
  SlsaProofs.legacy_refused
  SlsaProofs.legacy_never_survives
  SlsaProofs.slsa_ignores_requirements
  SlsaProofs.keys_back_nothing
  SlsaProofs.key_signed_claim_refused
  SlsaProofs.node_inexact_refused
  SlsaProofs.passedFor_slsa_mono
  SlsaProofs.extPassed_slsa_mono
  SlsaProofs.externalOk_slsa_mono
  SlsaProofs.phaseFrom_slsa_mono
  SlsaProofs.prune_slsa
  SlsaProofs.slsa_monotone
  SlsaProofs.provenance_backed_passes
  SlsaProofs.provenance_unbacked_refused
  SlsaProofs.slsa_check_decides
  SlsaProofs.legacy_trace_refused
  SlsaProofs.unmatched_signer_does_not_back
  SlsaProofs.key_signed_claim_trace
  SlsaProofs.node_trace
  SlsaProofs.unreadable_builders_refused
  SlsaProofs.external_trace
  SlsaProofs.external_legacy_trace
  SlsaProofs.external_optional_refused
  survivor_admitted

end CilockPolicy
