/-
  InlineLeaves.Merkle: the RFC 6962 tree hash over an abstract hash function,
  and the reduction "equal roots mean equal leaf sequences, or a hash
  collision".

  SHA-256 is an opaque `H : Bytes → Bytes`. Nothing here assumes it is
  collision resistant. The only structural hypothesis is `Sized H`, that
  every output is 32 bytes, which SHA-256 meets by definition.

  Collision claims are SCOPED. `Collision H` (two distinct inputs, anywhere,
  with one output) is true of every `Sized H` (`sized_collision`, a
  pigeonhole proof), so "or `Collision H`" is a vacuous disjunct and
  "assume `¬ Collision H`" is an unsatisfiable hypothesis. A theorem here
  concludes `CollidesOn H S` for the finite list `S` of pre-images it hashes,
  and a corollary assumes `¬ CollidesOn H S`, which can hold of SHA-256.
-/
import NonVacuity

namespace InlineLeaves
open NonVacuity

abbrev Bytes := List UInt8

/-- Every output of `H` is 32 bytes (SHA-256's digest size). -/
@[hypothesis] def Sized (H : Bytes → Bytes) : Prop := ∀ x, (H x).length = 32

/-- `H` has a collision: two distinct inputs with one output. Collision
    resistance of SHA-256 is the claim that nobody can exhibit one. -/
def Collision (H : Bytes → Bytes) : Prop := ∃ x y : Bytes, x ≠ y ∧ H x = H y

/-- Pigeonhole on naturals: `N + 1` points mapped into `N` slots share a slot. -/
theorem pigeon : ∀ (N : Nat) (g : Nat → Nat), (∀ k, k ≤ N → g k < N) →
    ∃ i j, i < j ∧ j ≤ N ∧ g i = g j := by
  intro N
  induction N with
  | zero => intro g hg; exact absurd (hg 0 (Nat.le_refl _)) (Nat.not_lt_zero _)
  | succ N ih =>
    intro g hg
    by_cases hex : ∃ i, i ≤ N ∧ g i = g (N + 1)
    · obtain ⟨i, hi, he⟩ := hex
      exact ⟨i, N + 1, by omega, Nat.le_refl _, he⟩
    · have hne : ∀ i, i ≤ N → g i ≠ g (N + 1) := fun i hi he => hex ⟨i, hi, he⟩
      have hv := hg (N + 1) (Nat.le_refl _)
      obtain ⟨i, j, hij, hjN, he⟩ := ih (fun k => if g k = N then g (N + 1) else g k) (by
        intro k hk
        have h1 := hg k (by omega)
        have h2 := hne k hk
        by_cases hc : g k = N
        · simp only [hc, ↓reduceIte]; omega
        · simp [hc]; omega)
      refine ⟨i, j, hij, by omega, ?_⟩
      have hi := hne i (by omega)
      have hj := hne j hjN
      by_cases hci : g i = N <;> by_cases hcj : g j = N <;> simp only [hci, hcj, ↓reduceIte] at he <;> omega

/-- Big-endian value of a byte string. -/
def val : Bytes → Nat
  | [] => 0
  | b :: t => b.toNat * 256 ^ t.length + val t

theorem val_lt : ∀ t : Bytes, val t < 256 ^ t.length
  | [] => by simp [val]
  | b :: t => by
    have ih := val_lt t
    have hb : b.toNat < 256 := b.toNat_lt
    simp only [val, List.length_cons, Nat.pow_succ]
    have : (b.toNat + 1) * 256 ^ t.length ≤ 256 * 256 ^ t.length := Nat.mul_le_mul_right _ hb
    rw [Nat.add_mul] at this
    rw [Nat.mul_comm (256 ^ t.length) 256]
    omega

theorem mul_aux (x y P v w : Nat) (hv : v < P) (h : x < y) : x * P + v < y * P + w := by
  have h1 : (x + 1) * P ≤ y * P := Nat.mul_le_mul_right P h
  have h2 : (x + 1) * P = x * P + P := Nat.succ_mul x P
  omega

theorem val_inj : ∀ (s t : Bytes), s.length = t.length → val s = val t → s = t
  | [], [], _, _ => rfl
  | [], _ :: _, h, _ => by simp at h
  | _ :: _, [], h, _ => by simp at h
  | a :: s, b :: t, hl, hv => by
    have hl' : s.length = t.length := by simpa using hl
    simp only [val] at hv
    rw [← hl'] at hv
    have hs := val_lt s
    have ht := val_lt t
    rw [← hl'] at ht
    have hab : a.toNat = b.toNat := by
      rcases Nat.lt_trichotomy a.toNat b.toNat with h | h | h
      · have := mul_aux _ _ _ _ (val t) hs h
        omega
      · exact h
      · have := mul_aux _ _ _ _ (val s) ht h
        omega
    have hv' : val s = val t := by rw [hab] at hv; omega
    have := val_inj s t hl' hv'
    have hab' : a = b := UInt8.toNat_inj.mp hab
    rw [hab', this]

/-- The contradiction behind an unscoped collision-resistance hypothesis. A
    hash with fixed-size output has a collision: the `256 ^ 32 + 1` inputs
    `[]`, `[0]`, `[0, 0]`, ... cannot all have distinct 32-byte outputs. So
    `Sized H ∧ ¬ Collision H` is unsatisfiable, and a theorem that assumes
    both (as `rebuilds_unique` once did) proves nothing about any `H` with
    32-byte outputs, SHA-256 included. -/
theorem sized_collision {H : Bytes → Bytes} (hs : Sized H) : Collision H := by
  obtain ⟨i, j, hij, hjN, he⟩ := pigeon (256 ^ 32) (fun k => val (H (List.replicate k 0)))
    (by intro k _; have := val_lt (H (List.replicate k 0)); rwa [hs] at this)
  refine ⟨List.replicate i 0, List.replicate j 0, ?_, ?_⟩
  · intro h
    have := congrArg List.length h
    simp at this
    omega
  · exact val_inj _ _ (by rw [hs, hs]) he
theorem eq_or_collision {H : Bytes → Bytes} {x y : Bytes} (h : H x = H y) :
    x = y ∨ Collision H := by
  by_cases hxy : x = y
  · exact Or.inl hxy
  · exact Or.inr ⟨x, y, hxy, h⟩

/-- The unscoped hypotheses are jointly unsatisfiable. -/
theorem sized_not_collision_free {H : Bytes → Bytes} (hs : Sized H) : ¬ ¬ Collision H :=
  fun h => h (sized_collision hs)

/-- `H` collides on the inputs in `S`. Unlike `Collision H`, this can be
    false of a 32-byte-output hash: `S` is a finite list the theorem names
    (the pre-images the verifier actually hashes), so `¬ CollidesOn H S` is
    a checkable fact about `H` and `S`, not a claim about all inputs. -/
@[hypothesis negated] def CollidesOn (H : Bytes → Bytes) (S : List Bytes) : Prop :=
  ∃ x ∈ S, ∃ y ∈ S, x ≠ y ∧ H x = H y

instance {H : Bytes → Bytes} {S : List Bytes} : Decidable (CollidesOn H S) :=
  inferInstanceAs (Decidable (∃ x ∈ S, ∃ y ∈ S, x ≠ y ∧ H x = H y))

theorem collidesOn_mono {H : Bytes → Bytes} {S T : List Bytes} (h : ∀ x ∈ S, x ∈ T) :
    CollidesOn H S → CollidesOn H T := by
  rintro ⟨x, hx, y, hy, hne, he⟩
  exact ⟨x, h x hx, y, h y hy, hne, he⟩

theorem collidesOn_collision {H : Bytes → Bytes} {S : List Bytes} (h : CollidesOn H S) :
    Collision H := by
  obtain ⟨x, _, y, _, hne, he⟩ := h
  exact ⟨x, y, hne, he⟩

theorem eq_or_collidesOn {H : Bytes → Bytes} {S : List Bytes} {x y : Bytes} (hx : x ∈ S)
    (hy : y ∈ S) (h : H x = H y) : x = y ∨ CollidesOn H S := by
  by_cases hxy : x = y
  · exact Or.inl hxy
  · exact Or.inr ⟨x, hx, y, hy, hxy, h⟩

/-- RFC 6962 §2.1: the split point of `n ≥ 2` leaves is the largest power of
    two strictly less than `n`. -/
def splitPt (n : Nat) : Nat := 2 ^ Nat.log2 (n - 1)

theorem splitPt_pos (n : Nat) : 0 < splitPt n := Nat.two_pow_pos _

theorem splitPt_lt {n : Nat} (h : 2 ≤ n) : splitPt n < n := by
  unfold splitPt
  have h1 : n - 1 ≠ 0 := by omega
  have h2 : 2 ^ Nat.log2 (n - 1) ≤ n - 1 := Nat.log2_self_le h1
  omega

set_option linter.unusedVariables false in
/-- RFC 6962 §2.1 MTH over leaves that are already the 32-byte pre-hashes the
    code hands to `merkle.NewTree`: `MTH({}) = H("")`, `MTH({d}) = H(0x00 ‖ d)`,
    and for `n ≥ 2`, `MTH(D) = H(0x01 ‖ MTH(D[0:k]) ‖ MTH(D[k:n]))`. -/
-- cite: attestation/merkle/merkle.go:80-89 sha256:733c826e35ca64c87eb0dc60c7a0af73f1d47d9946f26875d50e3d97de77ce00
-- cite: attestation/merkle/merkle.go:95-107 sha256:cc1f1a581bb9b9fb853a21c8ee5a20166fa25050f7805359ef8c49a56280b2ee
-- cite: attestation/merkle/merkle.go:110-121 sha256:20fd3b3ab1396d9acf2bae5a5eb30856b2f93773564d5df22ebb0f925b0b9514
def mth (H : Bytes → Bytes) (l : List Bytes) : Bytes :=
  if h0 : l.length = 0 then H []
  else if h1 : l.length = 1 then H (0 :: l.headD [])
  else
    H (1 :: (mth H (l.take (splitPt l.length)) ++ mth H (l.drop (splitPt l.length))))
termination_by l.length
decreasing_by
  all_goals simp only [List.length_take, List.length_drop]
  all_goals have := splitPt_pos l.length; have := splitPt_lt (n := l.length) (by omega); omega

/-- The bytes `mth` feeds to `H` at the root. -/
def rootPre (H : Bytes → Bytes) (l : List Bytes) : Bytes :=
  match l with
  | [] => []
  | [x] => 0 :: x
  | _ :: _ :: _ => 1 :: (mth H (l.take (splitPt l.length)) ++ mth H (l.drop (splitPt l.length)))

theorem mth_eq (H : Bytes → Bytes) (l : List Bytes) : mth H l = H (rootPre H l) := by
  match l with
  | [] => rw [mth]; simp [rootPre]
  | [x] => rw [mth]; simp [rootPre]
  | a :: b :: t => rw [mth]; simp [rootPre]

set_option linter.unusedVariables false in
/-- Every byte string `mth H l` feeds to `H`: the root pre-image and, for two
    or more leaves, the pre-images of both subtrees. The scope of a collision
    claim about a tree. -/
def inputs (H : Bytes → Bytes) (l : List Bytes) : List Bytes :=
  if h : 2 ≤ l.length then
    rootPre H l :: (inputs H (l.take (splitPt l.length)) ++ inputs H (l.drop (splitPt l.length)))
  else [rootPre H l]
termination_by l.length
decreasing_by
  all_goals simp only [List.length_take, List.length_drop]
  all_goals have := splitPt_pos l.length; have := splitPt_lt (n := l.length) h; omega

theorem rootPre_mem_inputs (H : Bytes → Bytes) (l : List Bytes) : rootPre H l ∈ inputs H l := by
  rw [inputs]; split <;> simp

theorem inputs_take_sub {H : Bytes → Bytes} {l : List Bytes} (h : 2 ≤ l.length) :
    ∀ x ∈ inputs H (l.take (splitPt l.length)), x ∈ inputs H l := by
  intro x hx; rw [inputs]; simp [h, hx]

theorem inputs_drop_sub {H : Bytes → Bytes} {l : List Bytes} (h : 2 ≤ l.length) :
    ∀ x ∈ inputs H (l.drop (splitPt l.length)), x ∈ inputs H l := by
  intro x hx; rw [inputs]; simp [h, hx]

/-- Two interior nodes with equal pre-images have equal child sequences, or
    `H` collides on the pre-images the two trees hash. -/
theorem mth_inj_node {H : Bytes → Bytes} (hs : Sized H) (n : Nat)
    (ih : ∀ (a b : List Bytes), a.length ≤ n → mth H a = mth H b →
      a = b ∨ CollidesOn H (inputs H a ++ inputs H b))
    (A B : List Bytes) (hAlen : 2 ≤ A.length) (hBlen : 2 ≤ B.length) (ha : A.length ≤ n + 1)
    (h : mth H (A.take (splitPt A.length)) ++ mth H (A.drop (splitPt A.length)) =
         mth H (B.take (splitPt B.length)) ++ mth H (B.drop (splitPt B.length))) :
    A = B ∨ CollidesOn H (inputs H A ++ inputs H B) := by
  have hl1 : (mth H (A.take (splitPt A.length))).length = 32 := by rw [mth_eq]; exact hs _
  have hl2 : (mth H (B.take (splitPt B.length))).length = 32 := by rw [mth_eq]; exact hs _
  obtain ⟨e1, e2⟩ := List.append_inj h (by rw [hl1, hl2])
  have hk := splitPt_lt hAlen
  have hk0 := splitPt_pos A.length
  have hkB := splitPt_lt hBlen
  have hkB0 := splitPt_pos B.length
  have i1 := ih (A.take (splitPt A.length)) (B.take (splitPt B.length))
    (by simp only [List.length_take]; omega) e1
  have i2 := ih (A.drop (splitPt A.length)) (B.drop (splitPt B.length))
    (by simp only [List.length_drop]; omega) e2
  have sub1 : ∀ x ∈ inputs H (A.take (splitPt A.length)) ++ inputs H (B.take (splitPt B.length)),
      x ∈ inputs H A ++ inputs H B := by
    intro x hx
    rcases List.mem_append.1 hx with hx | hx
    · exact List.mem_append_left _ (inputs_take_sub hAlen x hx)
    · exact List.mem_append_right _ (inputs_take_sub hBlen x hx)
  have sub2 : ∀ x ∈ inputs H (A.drop (splitPt A.length)) ++ inputs H (B.drop (splitPt B.length)),
      x ∈ inputs H A ++ inputs H B := by
    intro x hx
    rcases List.mem_append.1 hx with hx | hx
    · exact List.mem_append_left _ (inputs_drop_sub hAlen x hx)
    · exact List.mem_append_right _ (inputs_drop_sub hBlen x hx)
  rcases i1 with i1 | i1
  · rcases i2 with i2 | i2
    · left
      rw [← List.take_append_drop (splitPt A.length) A, ← List.take_append_drop (splitPt B.length) B, i1, i2]
    · exact Or.inr (collidesOn_mono sub2 i2)
  · exact Or.inr (collidesOn_mono sub1 i1)

/-- The step: equal root pre-images give equal sequences (or a collision on
    the hashed pre-images), given the claim for every shorter sequence. -/
theorem mth_inj_step {H : Bytes → Bytes} (hs : Sized H) (n : Nat)
    (ih : ∀ (a b : List Bytes), a.length ≤ n → mth H a = mth H b →
      a = b ∨ CollidesOn H (inputs H a ++ inputs H b)) :
    ∀ (a b : List Bytes), a.length ≤ n + 1 → rootPre H a = rootPre H b →
      a = b ∨ CollidesOn H (inputs H a ++ inputs H b) := by
  intro a b ha h
  match a, b, h with
  | [], [], _ => exact Or.inl rfl
  | [], [y], h => simp [rootPre] at h
  | [], c :: d :: t, h => simp [rootPre] at h
  | [x], [], h => simp [rootPre] at h
  | [x], [y], h =>
    left; simp [rootPre] at h; rw [h]
  | [x], c :: d :: t, h => simp [rootPre] at h
  | a1 :: a2 :: t, [], h => simp [rootPre] at h
  | a1 :: a2 :: t, [y], h => simp [rootPre] at h
  | a1 :: a2 :: t, c :: d :: u, h =>
    simp only [rootPre, List.cons.injEq, true_and] at h
    exact mth_inj_node hs n ih (a1 :: a2 :: t) (c :: d :: u) (by simp) (by simp) ha h

/-- A tree hash is injective on leaf sequences up to a collision among the
    pre-images the two trees hash: equal roots mean equal sequences, or two
    distinct pre-images in `inputs H a ++ inputs H b` share a hash. Interior
    nodes and leaves are separated by the 0x01 and 0x00 prefixes, and the
    split is recovered from the 32-byte child hashes. -/
theorem mth_inj {H : Bytes → Bytes} (hs : Sized H) :
    ∀ (n : Nat) (a b : List Bytes), a.length ≤ n → mth H a = mth H b →
      a = b ∨ CollidesOn H (inputs H a ++ inputs H b) := by
  intro n
  induction n with
  | zero =>
    intro a b ha h
    have : a = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst this
    rw [mth_eq, mth_eq] at h
    rcases eq_or_collidesOn (S := inputs H [] ++ inputs H b) (List.mem_append_left _ (rootPre_mem_inputs H _))
        (List.mem_append_right _ (rootPre_mem_inputs H _)) h with h | h
    · match b, h with
      | [], _ => exact Or.inl rfl
      | [x], h => simp [rootPre] at h
      | c :: d :: t, h => simp [rootPre] at h
    · exact Or.inr h
  | succ n ih =>
    intro a b ha h
    rw [mth_eq, mth_eq] at h
    rcases eq_or_collidesOn (S := inputs H a ++ inputs H b) (List.mem_append_left _ (rootPre_mem_inputs H _))
        (List.mem_append_right _ (rootPre_mem_inputs H _)) h with h | h
    · exact mth_inj_step hs n ih a b ha h
    · exact Or.inr h

theorem mth_inj' {H : Bytes → Bytes} (hs : Sized H) (a b : List Bytes) (h : mth H a = mth H b) :
    a = b ∨ CollidesOn H (inputs H a ++ inputs H b) := mth_inj hs a.length a b (Nat.le_refl _) h

end InlineLeaves
