/-
  InlineLeaves.Audit: every headline result and the axioms it rests on.
  `lake build` prints one `#print axioms` line per theorem; each must list
  only Lean's core axioms (propext, Quot.sound, Classical.choice).
  `sorryAx` or `Lean.ofReduceBool` in any line is a failure.
-/
import InlineLeaves.Witness
import InlineLeaves.Sha256Vectors
import InlineLeaves.AuditCmd

namespace InlineLeaves

-- the tree hash
#print axioms mth_eq
#print axioms mth_inj
#print axioms mth_inj'
-- 1. no dual reading
#print axioms preimage_lengths
#print axioms no_dual_preimage
#print axioms no_dual_leaf_hash
#print axioms no_dual_recorded
-- 2. mixed trees refused
#print axioms accepted_spec
#print axioms mixed_recorded_refused
#print axioms rebuilds_unique
#print axioms mixed_refused
#print axioms no_dual_recorded_mixed
-- 3. soundness
#print axioms content_sound
#print axioms content_sound_unconditional
#print axioms pathBound_sound
-- 4. the 34-byte confusion attack
#print axioms confusion_coincides
#print axioms confusable_refused
#print axioms badDigest_of_length
#print axioms attack_would_reproduce_root
#print axioms attack_digest_is_34_bytes
#print axioms attack_refused
-- 5. non-vacuity
#print axioms content_complete
#print axioms pathBound_complete
#print axioms honest_path_bound_verifies
#print axioms real_content_tree_verifies
#print axioms real_pathbound_tree_verifies
#print axioms real_mixed_recorded_refused
#print axioms real_mixed_root_refused
#print axioms captured_fixture_verifies
#print axioms captured_fixture_content_variant
-- the boundary, and the instance
#print axioms dup_path_refused
#print axioms sha256_sized
#print axioms sha256_no_dual_recorded
-- the scoped collision claims: the unscoped form is unsatisfiable, the scoped one is inhabited
#print axioms sized_collision
#print axioms sized_not_collision_free
#print axioms unscoped_assumptions_unsatisfiable
#print axioms sized_inhabited
#print axioms collidesOn_inhabited
#print axioms pathBound_complete_inhabited
#print axioms mixed_refused_inhabited
#print axioms no_dual_recorded_mixed_inhabited
#print axioms leaf_hashes_differ
#print axioms content_sound_inhabited
#print axioms pathBound_sound_inhabited
-- the SHA-256 vectors
#print axioms sha256_empty_nist
#print axioms sha256_abc_nist
-- the sort and dedup
#print axioms mem_canon
#print axioms sortByPath_perm
#print axioms lastWins_of_nodup
#print axioms lastWins_of_distinct
-- the same list, as a build-failing check (`#print` alone cannot fail)
#core_axioms mth_eq
  mth_inj
  mth_inj'
  preimage_lengths
  no_dual_preimage
  no_dual_leaf_hash
  no_dual_recorded
  accepted_spec
  mixed_recorded_refused
  rebuilds_unique
  mixed_refused
  no_dual_recorded_mixed
  content_sound
  content_sound_unconditional
  pathBound_sound
  confusion_coincides
  confusable_refused
  badDigest_of_length
  attack_would_reproduce_root
  attack_digest_is_34_bytes
  attack_refused
  content_complete
  pathBound_complete
  honest_path_bound_verifies
  real_content_tree_verifies
  real_pathbound_tree_verifies
  real_mixed_recorded_refused
  real_mixed_root_refused
  captured_fixture_verifies
  captured_fixture_content_variant
  dup_path_refused
  sha256_sized
  sha256_no_dual_recorded
  sized_collision
  sized_not_collision_free
  unscoped_assumptions_unsatisfiable
  sized_inhabited
  collidesOn_inhabited
  pathBound_complete_inhabited
  mixed_refused_inhabited
  no_dual_recorded_mixed_inhabited
  leaf_hashes_differ
  content_sound_inhabited
  pathBound_sound_inhabited
  sha256_empty_nist
  sha256_abc_nist
  mem_canon
  sortByPath_perm
  lastWins_of_nodup
  lastWins_of_distinct

end InlineLeaves
