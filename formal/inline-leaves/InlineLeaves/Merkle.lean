/-
  InlineLeaves.Merkle: the RFC 6962 tree hash over an abstract hash function,
  and the reduction "equal roots mean equal leaf sequences, or a hash
  collision".

  SHA-256 is an opaque `H : Bytes → Bytes`. Nothing here assumes it is
  collision resistant: `Collision H` is a proposition a theorem concludes
  (as a disjunct) or a hypothesis a corollary assumes away. The only
  structural hypothesis is `Sized H`, that every output is 32 bytes, which
  SHA-256 meets by definition.
-/
namespace InlineLeaves

abbrev Bytes := List UInt8

/-- Every output of `H` is 32 bytes (SHA-256's digest size). -/
def Sized (H : Bytes → Bytes) : Prop := ∀ x, (H x).length = 32

/-- `H` has a collision: two distinct inputs with one output. Collision
    resistance of SHA-256 is the claim that nobody can exhibit one. -/
def Collision (H : Bytes → Bytes) : Prop := ∃ x y : Bytes, x ≠ y ∧ H x = H y

theorem eq_or_collision {H : Bytes → Bytes} {x y : Bytes} (h : H x = H y) :
    x = y ∨ Collision H := by
  by_cases hxy : x = y
  · exact Or.inl hxy
  · exact Or.inr ⟨x, y, hxy, h⟩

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

/-- Two interior nodes with equal pre-images have equal child sequences, or
    `H` collides. -/
theorem mth_inj_node {H : Bytes → Bytes} (hs : Sized H) (n : Nat)
    (ih : ∀ (a b : List Bytes), a.length ≤ n → mth H a = mth H b → a = b ∨ Collision H)
    (A B : List Bytes) (hAlen : 2 ≤ A.length) (hBlen : 2 ≤ B.length) (ha : A.length ≤ n + 1)
    (h : mth H (A.take (splitPt A.length)) ++ mth H (A.drop (splitPt A.length)) =
         mth H (B.take (splitPt B.length)) ++ mth H (B.drop (splitPt B.length))) :
    A = B ∨ Collision H := by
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
  rcases i1 with i1 | i1
  · rcases i2 with i2 | i2
    · left
      rw [← List.take_append_drop (splitPt A.length) A, ← List.take_append_drop (splitPt B.length) B, i1, i2]
    · exact Or.inr i2
  · exact Or.inr i1

/-- The step: equal root pre-images give equal sequences (or a collision),
    given the claim for every shorter sequence. -/
theorem mth_inj_step {H : Bytes → Bytes} (hs : Sized H) (n : Nat)
    (ih : ∀ (a b : List Bytes), a.length ≤ n → mth H a = mth H b → a = b ∨ Collision H) :
    ∀ (a b : List Bytes), a.length ≤ n + 1 → rootPre H a = rootPre H b → a = b ∨ Collision H := by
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

/-- A tree hash is injective on leaf sequences up to a collision in `H`:
    equal roots mean equal sequences, or `H` collides. Interior nodes and
    leaves are separated by the 0x01 and 0x00 prefixes, and the split is
    recovered from the 32-byte child hashes. -/
theorem mth_inj {H : Bytes → Bytes} (hs : Sized H) :
    ∀ (n : Nat) (a b : List Bytes), a.length ≤ n → mth H a = mth H b → a = b ∨ Collision H := by
  intro n
  induction n with
  | zero =>
    intro a b ha h
    have : a = [] := List.eq_nil_of_length_eq_zero (by omega)
    subst this
    rw [mth_eq, mth_eq] at h
    rcases eq_or_collision h with h | h
    · match b, h with
      | [], _ => exact Or.inl rfl
      | [x], h => simp [rootPre] at h
      | c :: d :: t, h => simp [rootPre] at h
    · exact Or.inr h
  | succ n ih =>
    intro a b ha h
    rw [mth_eq, mth_eq] at h
    rcases eq_or_collision h with h | h
    · exact mth_inj_step hs n ih a b ha h
    · exact Or.inr h

theorem mth_inj' {H : Bytes → Bytes} (hs : Sized H) (a b : List Bytes) (h : mth H a = mth H b) :
    a = b ∨ Collision H := mth_inj hs a.length a b (Nat.le_refl _) h

end InlineLeaves
