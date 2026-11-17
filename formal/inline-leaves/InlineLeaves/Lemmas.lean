/-
  InlineLeaves.Lemmas: what the sort, dedup and collapse in `Verify` preserve,
  and the injectivity facts the theorems use.
-/
import InlineLeaves.Verify

namespace InlineLeaves

/-! ### Sorting and deduplicating -/

theorem ins_perm (x : Bytes) : ∀ l : List Bytes, (ins x l).Perm (x :: l)
  | [] => List.Perm.refl _
  | y :: ys => by
    unfold ins
    split
    · exact List.Perm.refl _
    · exact ((ins_perm x ys).cons y).trans (List.Perm.swap x y ys)

theorem isort_perm : ∀ l : List Bytes, (isort l).Perm l
  | [] => List.Perm.refl _
  | x :: xs => by
    unfold isort
    exact (ins_perm x (isort xs)).trans ((isort_perm xs).cons x)

theorem mem_dedupAdj : ∀ (l : List Bytes) (x : Bytes), x ∈ dedupAdj l ↔ x ∈ l
  | [], x => by simp [dedupAdj]
  | [a], x => by simp [dedupAdj]
  | a :: b :: t, x => by
    have ih := mem_dedupAdj (b :: t) x
    by_cases h : a = b
    · subst h
      simp only [dedupAdj, ite_true, ih]
      simp
    · simp only [dedupAdj, h, ite_false, List.mem_cons, ih]

/-- The canonical leaf set holds exactly the digests it was built from. -/
theorem mem_canon (ds : List Bytes) (x : Bytes) : x ∈ canon ds ↔ x ∈ ds := by
  unfold canon
  rw [mem_dedupAdj]
  exact (isort_perm ds).mem_iff

theorem insP_perm (x : Leaf) : ∀ l : List Leaf, (insP x l).Perm (x :: l)
  | [] => List.Perm.refl _
  | y :: ys => by
    unfold insP
    split
    · exact ((insP_perm x ys).cons y).trans (List.Perm.swap x y ys)
    · exact List.Perm.refl _

theorem sortByPath_perm : ∀ l : List Leaf, (sortByPath l).Perm l
  | [] => List.Perm.refl _
  | x :: xs => by
    unfold sortByPath
    exact (insP_perm x (sortByPath xs)).trans ((sortByPath_perm xs).cons x)

/-- With distinct paths, the path-to-digest map drops nothing. -/
theorem lastWins_of_nodup : ∀ L : List Leaf, (L.map Leaf.path).Nodup → lastWins L = L
  | [], _ => rfl
  | l :: t, h => by
    rw [List.map_cons, List.nodup_cons] at h
    have hn : t.any (fun m => m.path == l.path) = false := by
      rw [Bool.eq_false_iff]
      intro hany
      rw [List.any_eq_true] at hany
      obtain ⟨m, hm, hp⟩ := hany
      exact h.1 (List.mem_map.2 ⟨m, hm, by simpa using hp⟩)
    simp only [lastWins, hn]
    simp [lastWins_of_nodup t h.2]

theorem lastWins_mem : ∀ (L : List Leaf) (x : Leaf), x ∈ lastWins L → x ∈ L
  | [], x, h => by simp [lastWins] at h
  | l :: t, x, h => by
    unfold lastWins at h
    split at h
    · exact List.mem_cons_of_mem _ (lastWins_mem t x h)
    · rcases List.mem_cons.1 h with rfl | h
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (lastWins_mem t x h)

/-- The guard in `verify` (`pathsDistinct`) leaves nothing for the
    path-to-digest map to drop. -/
theorem lastWins_of_distinct : ∀ L : List Leaf, pathsDistinct L = true → lastWins L = L
  | [], _ => rfl
  | l :: t, h => by
    simp only [pathsDistinct, Bool.and_eq_true, Bool.not_eq_true'] at h
    simp only [lastWins, h.1]
    simp [lastWins_of_distinct t h.2]

/-- Not distinct, in the form the refusal theorem needs. -/
theorem not_distinct_nonempty : ∀ L : List Leaf, ¬ pathsDistinct L = true → L ≠ []
  | [], h => absurd rfl h
  | _ :: _, _ => by simp

/-! ### Injectivity -/

/-- Equal hashes of equal-length-32-tailed strings: the path-bound preimage
    determines its path and digest when the digest is 32 bytes. -/
theorem pathPreimage_inj {p p' d d' : Bytes} (hd : d.length = 32) (hd' : d'.length = 32)
    (h : pathPreimage p d = pathPreimage p' d') : p = p' ∧ d = d' := by
  unfold pathPreimage at h
  obtain ⟨h1, h2⟩ := List.append_inj' h (by rw [hd, hd'])
  exact ⟨List.append_cancel_right h1, h2⟩

theorem map_inj_or_collision {H : Bytes → Bytes} :
    ∀ (l l' : List Bytes), l.map H = l'.map H → l = l' ∨ CollidesOn H (l ++ l')
  | [], [], _ => Or.inl rfl
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | x :: xs, y :: ys, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    have hx : x ∈ (x :: xs) ++ (y :: ys) := List.mem_append_left _ List.mem_cons_self
    have hy : y ∈ (x :: xs) ++ (y :: ys) := List.mem_append_right _ List.mem_cons_self
    rcases eq_or_collidesOn hx hy h.1 with hxy | hc
    · rcases map_inj_or_collision xs ys h.2 with hl | hc
      · exact Or.inl (by rw [hxy, hl])
      · refine Or.inr (collidesOn_mono ?_ hc)
        intro z hz
        rcases List.mem_append.1 hz with hz | hz
        · exact List.mem_append_left _ (List.mem_cons_of_mem _ hz)
        · exact List.mem_append_right _ (List.mem_cons_of_mem _ hz)
    · exact Or.inr hc

end InlineLeaves
