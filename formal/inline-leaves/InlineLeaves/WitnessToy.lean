/-
  InlineLeaves.WitnessToy: non-vacuity of the scoped hypotheses, over a toy hash.

  The theorems of `Theorems.lean` hold of every hash `H`. What each corollary
  assumes is `Sized H` and `¬ CollidesOn H S` for a finite scope `S`. Those
  are satisfiable if one hash meets them on concrete trees, and the kernel
  decides that. SHA-256 was the hash, and its kernel evaluation was 90% of
  the build (470 of 520 s). `toyH` is a 32-byte-output hash that is cheap to
  evaluate, with no collision on any scope below (each `decide +kernel`
  fails the build if it had one), so the same hypotheses are discharged and
  the same conclusions are real verdicts. `toyH` has collisions elsewhere, as
  any `Sized` hash must (`sized_collision`); nothing here claims otherwise.
  What holds of the real SHA-256 is in `Witness.lean`, and the differential
  vectors are generated with it.
-/
import InlineLeaves.Theorems

namespace InlineLeaves.Toy
open NonVacuity

/-- A 32-byte hash: byte `i` mixes the input bytes at positions `i` mod 32
    with their positions, and the length. -/
def toyH (x : Bytes) : Bytes :=
  (List.range 32).map fun i =>
    ((x.zipIdx.foldl (fun s (p : UInt8 × Nat) =>
        if p.2 % 32 = i then s + (p.1.toNat + 1) * (p.2 + 1) else s) (x.length * (i + 1))) % 256).toUInt8

theorem toy_sized : Sized toyH := by
  intro x
  simp [toyH]

def D : Bytes := toyH [0x78]  -- the digest of "x", as in #19523's test
def pA : Bytes := [0x61]

/-! ### The 34-byte attack, at the toy hash -/

def honestLeaf : Leaf := ⟨pA, D, none⟩
def attackLeaf : Leaf := ⟨[0x66], confusable pA D, none⟩   -- a 34-byte "digest"

/-- Without the length check the attack would work: the content-only root of
    the one leaf whose "digest" is `"a" ‖ 0x00 ‖ D` is the path-bound root of
    `("a", D)`. -/
theorem toy_attack_would_reproduce_root :
    some (contentRoot toyH [attackLeaf]) = pathRoot toyH [honestLeaf] := by decide +kernel

theorem toy_attack_digest_is_34_bytes : attackLeaf.digest.length = 34 := by decide +kernel

/-- It does not work: the verifier refuses the 34-byte digest, for the root
    the attack aims at. -/
theorem toy_attack_refused :
    verify toyH [attackLeaf] (pathRoot toyH [honestLeaf]) = .badDigest := by decide +kernel

/-- The honest leaf, same root, verifies as path-bound. -/
theorem toy_honest_path_bound_verifies :
    verify toyH [honestLeaf] (pathRoot toyH [honestLeaf]) = .accepted .pathBound := by decide +kernel


/-- The 2-element scope of `no_dual_leaf_hash` is collision free at the toy hash,
    so the content-only leaf of `D` and the path-bound leaf of `("a", D)`
    hash differently. -/
theorem leaf_hashes_differ : contentPre toyH D ≠ pathPre toyH pA D := by
  intro h
  have := no_dual_leaf_hash (H := toyH) (p := pA) (d := D) (d' := D) (by decide +kernel)
    (by decide +kernel) h
  revert this
  decide +kernel


/-! ### Non-vacuity at the toy hash -/

def l1 : Leaf := ⟨[0x61], toyH [1], none⟩
def l2 : Leaf := ⟨[0x62], toyH [2], none⟩
def l3 : Leaf := ⟨[0x63], toyH [3], none⟩
def tree3 : List Leaf := [l1, l2, l3]
def tree2 : List Leaf := [l1, l2]

/-- A content-only tree verifies, with every recorded leafHash its content
    hash. -/
theorem toy_content_tree_verifies :
    verify toyH (tree2.map fun l => { l with recorded := some (toyH l.digest) })
        (some (contentRoot toyH tree2)) = .accepted .content := by decide +kernel

/-- A path-bound tree verifies, with every recorded leafHash its path-bound
    hash, and the leaves given out of path order. -/
theorem toy_pathbound_tree_verifies :
    verify toyH ([l3, l1, l2].map fun l => { l with recorded := some (toyH (l.path ++ [0] ++ l.digest)) })
        (pathRoot toyH tree3) = .accepted .pathBound := by decide +kernel

/-- A mixed tree is refused, in the two ways #19523 refuses it: a leafHash from
    the other construction, and a root built from pre-hashes of both. -/
theorem toy_mixed_recorded_refused :
    verify toyH [{ l1 with recorded := some (toyH (l1.path ++ [0] ++ l1.digest)) }, l2]
        (some (contentRoot toyH tree2)) = .leafHashMismatch := by decide +kernel

theorem toy_mixed_root_refused :
    verify toyH [l1, l2]
        (some (mth toyH [toyH (l1.path ++ [0] ++ l1.digest), toyH l2.digest])) = .rootMismatch := by decide +kernel


/-- The scoped replacement: no two distinct pre-images in the tree's scope
    share a hash, checked by the kernel. -/
theorem tree3_scope_collision_free : ¬ CollidesOn toyH (scopeL toyH tree3) := by decide +kernel

/-- `pathBound_complete` at the toy hash, every hypothesis discharged: the
    hypothesis bundle is satisfiable, and the conclusion is the real verdict
    (the same tree is refused by `toy_mixed_root_refused` when mixed). -/
theorem pathBound_complete_inhabited :
    verify toyH tree3 (pathRoot toyH tree3) = .accepted .pathBound := by
  have hr : pathRoot toyH tree3 =
      some (mth toyH ((sortByPath tree3).map fun l => pathPre toyH l.path l.digest)) := by
    decide +kernel
  rw [hr]
  exact pathBound_complete (L := tree3) toy_sized tree3_scope_collision_free (by decide +kernel)
    (by decide +kernel) (by decide +kernel) hr (by decide +kernel)

/-- A mixed tree: `l1` recorded under the path-bound construction, `l2`
    unrecorded, the root the content-only one. -/
def mixedL : List Leaf :=
  [{ l1 with recorded := some (toyH (l1.path ++ [0] ++ l1.digest)) }, l2]

theorem mixedL_scope_collision_free : ¬ CollidesOn toyH (scopeL toyH mixedL) := by decide +kernel

/-- `mixed_refused` and `rebuilds_unique` at the toy hash: the scoped hypotheses
    hold, a construction rebuilds the root, and no verdict accepts. -/
theorem mixed_refused_inhabited (c' : Cons) :
    verify toyH mixedL (some (contentRoot toyH mixedL)) ≠ .accepted c' :=
  mixed_refused (c := .content) toy_sized mixedL_scope_collision_free (by decide +kernel)
    (by decide +kernel) rfl (by decide +kernel) c'

/-- The hypotheses of `no_dual_recorded_mixed` hold at the toy hash on a tree with
    one content-recorded and one path-recorded leaf, and no verdict accepts. -/
def dualL : List Leaf :=
  [{ l1 with recorded := some (toyH l1.digest) },
   { l2 with recorded := some (toyH (l2.path ++ [0] ++ l2.digest)) }]

theorem dualL_scope_collision_free : ¬ CollidesOn toyH (leafInputs dualL) := by decide +kernel

theorem no_dual_recorded_mixed_inhabited (s : Option Bytes) (c : Cons) :
    verify toyH dualL s ≠ .accepted c :=
  no_dual_recorded_mixed (L := dualL) (l1 := { l1 with recorded := some (toyH l1.digest) })
    (l2 := { l2 with recorded := some (toyH (l2.path ++ [0] ++ l2.digest)) })
    dualL_scope_collision_free (by decide +kernel) (by decide +kernel) (by decide +kernel)
    rfl rfl c
/-- The signed digest list: the digests of `tree2`, repeated and out of order. -/
def D2 : List Bytes := [toyH [2], toyH [1], toyH [1]]

theorem D2_scope_collision_free : ¬ CollidesOn toyH (contentScope toyH tree2 D2) := by
  decide +kernel

theorem D2_accepted :
    verify toyH tree2 (some (mth toyH ((canon D2).map (contentPre toyH)))) = .accepted .content := by
  decide +kernel

/-- `content_sound_unconditional` at the toy hash: the collision disjunct is
    refuted on a signed list that differs from the leaves' digests in order
    and multiplicity, so the conclusion (same members) is a real statement. -/
theorem content_sound_inhabited : ∀ x, x ∈ tree2.map Leaf.digest ↔ x ∈ D2 :=
  (content_sound_unconditional (L := tree2) (D := D2) toy_sized D2_accepted).resolve_right
    D2_scope_collision_free

def S3 : List (Bytes × Bytes) := tree3.map fun l => (l.path, l.digest)

theorem S3_scope_collision_free : ¬ CollidesOn toyH (pathScope toyH tree3 S3) := by
  decide +kernel

theorem S3_accepted :
    verify toyH tree3 (some (mth toyH (S3.map fun q => pathPre toyH q.1 q.2))) =
      .accepted .pathBound := by
  decide +kernel

theorem S3_digests : ∀ q ∈ S3, q.2.length = 32 := by decide +kernel

/-- `pathBound_sound` at the toy hash: the collision disjunct is refuted, so the
    leaves' (path, digest) pairs are a permutation of the signed pairs. -/
theorem pathBound_sound_inhabited : (tree3.map fun l => (l.path, l.digest)).Perm S3 :=
  (pathBound_sound (L := tree3) (S := S3) toy_sized S3_digests S3_accepted).resolve_right
    S3_scope_collision_free
/-- The scoped collision-freeness the corollaries assume is satisfiable at
    SHA-256 on every scope they name: `pathBound_complete` and `mixed_refused`
    (`scopeL`), `no_dual_recorded_mixed` (`leafInputs`), `content_sound` and
    `pathBound_sound` (`contentScope`, `pathScope`), `no_dual_leaf_hash`
    (the two-element scope). Each is decided by the kernel. -/
@[witness CollidesOn] theorem collidesOn_inhabited :
    ¬ CollidesOn toyH (scopeL toyH tree3) ∧ ¬ CollidesOn toyH (scopeL toyH mixedL) ∧
      ¬ CollidesOn toyH (leafInputs dualL) ∧
      ¬ CollidesOn toyH (contentScope toyH tree2 D2) ∧
      ¬ CollidesOn toyH (pathScope toyH tree3 S3) ∧
      ¬ CollidesOn toyH [contentPreimage D, pathPreimage pA D] :=
  ⟨tree3_scope_collision_free, mixedL_scope_collision_free, dualL_scope_collision_free,
    D2_scope_collision_free, S3_scope_collision_free, by decide +kernel⟩

end InlineLeaves.Toy
