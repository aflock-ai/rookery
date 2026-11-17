/-
  InlineLeaves.Witness: what is true of the real SHA-256 without evaluating it
  in the kernel: it meets `Sized` (a proof, not a run), and the unscoped
  assumptions cannot hold of it. Evaluating SHA-256 in the kernel took 470 s of
  a 7 minute build, so every witness that needed a hash to run is in
  `WitnessToy`, over a hash the kernel evaluates cheaply. The executable
  SHA-256 is held to the NIST vectors in `Sha256Vectors`, and the real
  differential vectors (the production fixtures included) are generated with
  it, natively, by `lake exe stale-gate`.
-/
import InlineLeaves.Theorems
import InlineLeaves.Sha256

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

/-! ### The theorems at SHA-256 -/

/-- The unscoped hypotheses of the previous statements cannot hold of
    SHA-256: it has 32-byte outputs, so by `sized_collision` it has a
    collision, and `¬ Collision sha256` is false. A theorem assuming it proves
    nothing about SHA-256. -/
theorem unscoped_assumptions_unsatisfiable : ¬ (Sized sha256 ∧ ¬ Collision sha256) :=
  fun ⟨hs, hc⟩ => hc (sized_collision hs)


/-- At SHA-256: if no two pre-images of the two leaves collide, no leaf hash
    reads under both constructions. -/
theorem sha256_no_dual_recorded {l l' : Leaf}
    (hcr : ¬ CollidesOn sha256 [contentPreimage l.digest, pathPreimage l'.path l'.digest])
    (hl : l.digest.length = 32) (hl' : l'.digest.length = 32) {h : Bytes}
    (hc : h = contentLeafPre sha256 l) (hp : h = pathLeafPre sha256 l') : False :=
  hcr (no_dual_recorded hl hl' hc hp)

/-- `Sized` is inhabited by the real hash. -/
@[witness Sized] theorem sized_inhabited : Sized sha256 := sha256_sized


end InlineLeaves
