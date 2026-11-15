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

/-- At SHA-256: if it has no collision, no leaf hash reads under both
    constructions. -/
theorem sha256_no_dual_recorded (hcr : ¬ Collision sha256) {l l' : Leaf}
    (hl : l.digest.length = 32) (hl' : l'.digest.length = 32) {h : Bytes}
    (hc : h = contentLeafPre sha256 l) (hp : h = pathLeafPre sha256 l') : False :=
  hcr (no_dual_recorded hl hl' hc hp)

end InlineLeaves
