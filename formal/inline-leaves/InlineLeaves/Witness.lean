/-
  InlineLeaves.Witness: the theorems at real SHA-256, and kernel-decided
  witnesses.

  `decide +kernel` evaluates a closed proposition in the kernel and adds no
  axiom (unlike `native_decide`, which adds `Lean.ofReduceBool`); `Audit.lean`
  prints the axioms of each witness.
-/
import InlineLeaves.Theorems
import InlineLeaves.Sha256
import InlineLeaves.Hex

namespace InlineLeaves
open NonVacuity
open Sha256

/-! ### SHA-256 meets the one structural hypothesis -/

theorem compress_length (h : List UInt32) (blk : List UInt8) : (compress h blk).length = 8 := by
  unfold compress
  split
  rfl

theorem foldl_compress_length : ∀ (bs : List (List UInt8)) (h : List UInt32),
    h.length = 8 → (bs.foldl compress h).length = 8
  | [], _, hh => hh
  | b :: bs, h, _ => foldl_compress_length bs (compress h b) (compress_length h b)

/-- Every SHA-256 output is 32 bytes. -/
theorem sha256_sized : Sized sha256 := by
  intro m
  unfold sha256
  have h := foldl_compress_length (blocks (pad m)) H0 (by decide)
  rw [List.length_flatMap]
  have : ∀ x : UInt32, (be32 x).length = 4 := fun _ => rfl
  simp only [this, List.map_const', h]
  decide

/-! ### The 34-byte attack, at SHA-256 -/

def D : Bytes := sha256 [0x78]            -- the SHA-256 of "x", as in #19523's test
def pA : Bytes := [0x61]                  -- the path "a"
def honestLeaf : Leaf := ⟨pA, D, none⟩
def attackLeaf : Leaf := ⟨[0x66], confusable pA D, none⟩   -- a 34-byte "digest"

/-- Without the length check the attack would work: the content-only root of
    the one leaf whose "digest" is `"a" ‖ 0x00 ‖ D` is the path-bound root of
    `("a", D)`. -/
theorem attack_would_reproduce_root :
    some (contentRoot sha256 [attackLeaf]) = pathRoot sha256 [honestLeaf] := by decide +kernel

theorem attack_digest_is_34_bytes : attackLeaf.digest.length = 34 := by decide +kernel

/-- It does not work: the verifier refuses the 34-byte digest, for the root
    the attack aims at. -/
theorem attack_refused :
    verify sha256 [attackLeaf] (pathRoot sha256 [honestLeaf]) = .badDigest := by decide +kernel

/-- The honest leaf, same root, verifies as path-bound. -/
theorem honest_path_bound_verifies :
    verify sha256 [honestLeaf] (pathRoot sha256 [honestLeaf]) = .accepted .pathBound := by decide +kernel

/-! ### Non-vacuity at SHA-256 -/

def l1 : Leaf := ⟨[0x61], sha256 [1], none⟩
def l2 : Leaf := ⟨[0x62], sha256 [2], none⟩
def l3 : Leaf := ⟨[0x63], sha256 [3], none⟩
def tree3 : List Leaf := [l1, l2, l3]
def tree2 : List Leaf := [l1, l2]

/-- A content-only tree verifies, with every recorded leafHash its content
    hash. -/
theorem real_content_tree_verifies :
    verify sha256 (tree2.map fun l => { l with recorded := some (sha256 l.digest) })
        (some (contentRoot sha256 tree2)) = .accepted .content := by decide +kernel

/-- A path-bound tree verifies, with every recorded leafHash its path-bound
    hash, and the leaves given out of path order. -/
theorem real_pathbound_tree_verifies :
    verify sha256 ([l3, l1, l2].map fun l => { l with recorded := some (sha256 (l.path ++ [0] ++ l.digest)) })
        (pathRoot sha256 tree3) = .accepted .pathBound := by decide +kernel

/-- A mixed tree is refused, in the two ways #19523 refuses it: a leafHash from
    the other construction, and a root built from pre-hashes of both. -/
theorem real_mixed_recorded_refused :
    verify sha256 [{ l1 with recorded := some (sha256 (l1.path ++ [0] ++ l1.digest)) }, l2]
        (some (contentRoot sha256 tree2)) = .leafHashMismatch := by decide +kernel

theorem real_mixed_root_refused :
    verify sha256 [l1, l2]
        (some (mth sha256 [sha256 (l1.path ++ [0] ++ l1.digest), sha256 l2.digest])) = .rootMismatch := by decide +kernel

/-- The captured production fixture of #19523 (product step "build", cilock
    of August 2026, one leaf), as strings, through the hex layer: it verifies
    as path-bound, and the model says it is not a content-only tree. -/
def fixtureLeaf : StrLeaf :=
  ⟨"cilock".toUTF8.toList, "5f970b71f5d1b2968a3a7186cf7a75055fb4e32da381587985e44ec1308a29e7",
    "7ed8802cb4cb443ebf2f910055b7ab2b106c0412459ee2cf7153bbc426b78120"⟩

def fixtureRoot : String := "dd2aa26dd403141af414772355d1482ff08b8e4abff2ee7336126f604397f9e2"

theorem captured_fixture_verifies :
    verifyStr sha256 [fixtureLeaf] fixtureRoot = .accepted .pathBound := by decide +kernel

/-- Re-signed as content-only, the same leaf under its content-only root
    verifies too. -/
theorem captured_fixture_content_variant :
    verifyStr sha256 [{ fixtureLeaf with leafHash := "" }]
      (hexLower (contentRoot sha256 [toLeaf fixtureLeaf])) = .accepted .content := by decide +kernel

/-! ### The theorems at SHA-256 -/

/-- The unscoped hypotheses of the previous statements cannot hold of
    SHA-256: it has 32-byte outputs, so by `sized_collision` it has a
    collision, and `¬ Collision sha256` is false. A theorem assuming it proves
    nothing about SHA-256. -/
theorem unscoped_assumptions_unsatisfiable : ¬ (Sized sha256 ∧ ¬ Collision sha256) :=
  fun ⟨hs, hc⟩ => hc (sized_collision hs)

/-- The scoped replacement: no two distinct pre-images in the tree's scope
    share a hash, checked by the kernel. -/
theorem tree3_scope_collision_free : ¬ CollidesOn sha256 (scopeL sha256 tree3) := by decide +kernel

/-- `pathBound_complete` at SHA-256, every hypothesis discharged: the
    hypothesis bundle is satisfiable, and the conclusion is the real verdict
    (the same tree is refused by `real_mixed_root_refused` when mixed). -/
theorem pathBound_complete_inhabited :
    verify sha256 tree3 (pathRoot sha256 tree3) = .accepted .pathBound := by
  have hr : pathRoot sha256 tree3 =
      some (mth sha256 ((sortByPath tree3).map fun l => pathPre sha256 l.path l.digest)) := by
    decide +kernel
  rw [hr]
  exact pathBound_complete (L := tree3) sha256_sized tree3_scope_collision_free (by decide +kernel)
    (by decide +kernel) (by decide +kernel) hr (by decide +kernel)

/-- A mixed tree: `l1` recorded under the path-bound construction, `l2`
    unrecorded, the root the content-only one. -/
def mixedL : List Leaf :=
  [{ l1 with recorded := some (sha256 (l1.path ++ [0] ++ l1.digest)) }, l2]

theorem mixedL_scope_collision_free : ¬ CollidesOn sha256 (scopeL sha256 mixedL) := by decide +kernel

/-- `mixed_refused` and `rebuilds_unique` at SHA-256: the scoped hypotheses
    hold, a construction rebuilds the root, and no verdict accepts. -/
theorem mixed_refused_inhabited (c' : Cons) :
    verify sha256 mixedL (some (contentRoot sha256 mixedL)) ≠ .accepted c' :=
  mixed_refused (c := .content) sha256_sized mixedL_scope_collision_free (by decide +kernel)
    (by decide +kernel) rfl (by decide +kernel) c'

/-- The hypotheses of `no_dual_recorded_mixed` hold at SHA-256 on a tree with
    one content-recorded and one path-recorded leaf, and no verdict accepts. -/
def dualL : List Leaf :=
  [{ l1 with recorded := some (sha256 l1.digest) },
   { l2 with recorded := some (sha256 (l2.path ++ [0] ++ l2.digest)) }]

theorem dualL_scope_collision_free : ¬ CollidesOn sha256 (leafInputs dualL) := by decide +kernel

theorem no_dual_recorded_mixed_inhabited (s : Option Bytes) (c : Cons) :
    verify sha256 dualL s ≠ .accepted c :=
  no_dual_recorded_mixed (L := dualL) (l1 := { l1 with recorded := some (sha256 l1.digest) })
    (l2 := { l2 with recorded := some (sha256 (l2.path ++ [0] ++ l2.digest)) })
    dualL_scope_collision_free (by decide +kernel) (by decide +kernel) (by decide +kernel)
    rfl rfl c

/-- The 2-element scope of `no_dual_leaf_hash` is collision free at SHA-256,
    so the content-only leaf of `D` and the path-bound leaf of `("a", D)`
    hash differently. -/
theorem leaf_hashes_differ : contentPre sha256 D ≠ pathPre sha256 pA D := by
  intro h
  have := no_dual_leaf_hash (H := sha256) (p := pA) (d := D) (d' := D) (by decide +kernel)
    (by decide +kernel) h
  revert this
  decide +kernel

/-- The signed digest list: the digests of `tree2`, repeated and out of order. -/
def D2 : List Bytes := [sha256 [2], sha256 [1], sha256 [1]]

theorem D2_scope_collision_free : ¬ CollidesOn sha256 (contentScope sha256 tree2 D2) := by
  decide +kernel

theorem D2_accepted :
    verify sha256 tree2 (some (mth sha256 ((canon D2).map (contentPre sha256)))) = .accepted .content := by
  decide +kernel

/-- `content_sound_unconditional` at SHA-256: the collision disjunct is
    refuted on a signed list that differs from the leaves' digests in order
    and multiplicity, so the conclusion (same members) is a real statement. -/
theorem content_sound_inhabited : ∀ x, x ∈ tree2.map Leaf.digest ↔ x ∈ D2 :=
  (content_sound_unconditional (L := tree2) (D := D2) sha256_sized D2_accepted).resolve_right
    D2_scope_collision_free

def S3 : List (Bytes × Bytes) := tree3.map fun l => (l.path, l.digest)

theorem S3_scope_collision_free : ¬ CollidesOn sha256 (pathScope sha256 tree3 S3) := by
  decide +kernel

theorem S3_accepted :
    verify sha256 tree3 (some (mth sha256 (S3.map fun q => pathPre sha256 q.1 q.2))) =
      .accepted .pathBound := by
  decide +kernel

theorem S3_digests : ∀ q ∈ S3, q.2.length = 32 := by decide +kernel

/-- `pathBound_sound` at SHA-256: the collision disjunct is refuted, so the
    leaves' (path, digest) pairs are a permutation of the signed pairs. -/
theorem pathBound_sound_inhabited : (tree3.map fun l => (l.path, l.digest)).Perm S3 :=
  (pathBound_sound (L := tree3) (S := S3) sha256_sized S3_digests S3_accepted).resolve_right
    S3_scope_collision_free

/-- At SHA-256: if no two pre-images of the two leaves collide, no leaf hash
    reads under both constructions. -/
theorem sha256_no_dual_recorded {l l' : Leaf}
    (hcr : ¬ CollidesOn sha256 [contentPreimage l.digest, pathPreimage l'.path l'.digest])
    (hl : l.digest.length = 32) (hl' : l'.digest.length = 32) {h : Bytes}
    (hc : h = contentLeafPre sha256 l) (hp : h = pathLeafPre sha256 l') : False :=
  hcr (no_dual_recorded hl hl' hc hp)

/-- `Sized` is inhabited by the real hash. -/
@[witness Sized] theorem sized_inhabited : Sized sha256 := sha256_sized

/-- The scoped collision-freeness the corollaries assume is satisfiable at
    SHA-256 on every scope they name: `pathBound_complete` and `mixed_refused`
    (`scopeL`), `no_dual_recorded_mixed` (`leafInputs`), `content_sound` and
    `pathBound_sound` (`contentScope`, `pathScope`), `no_dual_leaf_hash`
    (the two-element scope). Each is decided by the kernel. -/
@[witness CollidesOn] theorem collidesOn_inhabited :
    ¬ CollidesOn sha256 (scopeL sha256 tree3) ∧ ¬ CollidesOn sha256 (scopeL sha256 mixedL) ∧
      ¬ CollidesOn sha256 (leafInputs dualL) ∧
      ¬ CollidesOn sha256 (contentScope sha256 tree2 D2) ∧
      ¬ CollidesOn sha256 (pathScope sha256 tree3 S3) ∧
      ¬ CollidesOn sha256 [contentPreimage D, pathPreimage pA D] :=
  ⟨tree3_scope_collision_free, mixedL_scope_collision_free, dualL_scope_collision_free,
    D2_scope_collision_free, S3_scope_collision_free, by decide +kernel⟩

end InlineLeaves
