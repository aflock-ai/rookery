/-
  InlineLeaves.Theorems: the security claim of #19523 and what it rests on.

  1. no dual reading         `preimage_lengths`, `no_dual_preimage`,
                             `no_dual_leaf_hash`, `no_dual_recorded`
  2. mixed trees refused     `accepted_spec`, `mixed_recorded_refused`,
                             `rebuilds_unique`, `mixed_refused`
  3. soundness               `content_sound`, `pathBound_sound`
  4. the 34-byte attack      `confusion_coincides`, `confusable_refused`,
                             `badDigest_of_length`
  5. non-vacuity             `content_complete`, `pathBound_complete`

  Collision resistance of the hash is never an axiom. A theorem that needs it
  concludes `… ∨ Collision H` ("or the hash has a collision"), and the
  corollaries below assume `¬ Collision H` explicitly.
-/
import InlineLeaves.Lemmas

namespace InlineLeaves

variable {H : Bytes → Bytes}

/-! ### 1. No dual reading -/

/-- The length claim of #19523, on bytes: a content-only leaf preimage is 32
    bytes, a path-bound one is `|path| + 33`, which is at least 34 for a
    non-empty path. -/
theorem preimage_lengths (p d : Bytes) (hd : d.length = 32) :
    (contentPreimage d).length = 32 ∧ (pathPreimage p d).length = p.length + 33 ∧
      (p ≠ [] → 34 ≤ (pathPreimage p d).length) := by
  refine ⟨hd, ?_, ?_⟩
  · simp [pathPreimage, hd] <;> omega
  · intro hp
    have : 0 < p.length := Nat.pos_of_ne_zero (fun h => hp (List.eq_nil_of_length_eq_zero h))
    simp [pathPreimage, hd] <;> omega

/-- No byte string is both a valid content-only preimage and a valid
    path-bound one, for any path (even the empty one the code refuses). -/
theorem no_dual_preimage (p d d' : Bytes) (hd : d.length = 32) (hd' : d'.length = 32) :
    contentPreimage d' ≠ pathPreimage p d := by
  intro h
  have h1 := (preimage_lengths p d hd).2.1
  have h2 := (preimage_lengths p d' hd').1
  rw [h] at h2
  omega

/-- The same, lifted to the leaf hash: a single pre-hash that reads as a
    content-only leaf of `d'` and a path-bound leaf of `(p, d)` exhibits a
    collision in the hash. -/
theorem no_dual_leaf_hash {p d d' : Bytes} (hd : d.length = 32) (hd' : d'.length = 32)
    (h : contentPre H d' = pathPre H p d) : Collision H := by
  have := no_dual_preimage p d d' hd hd'
  rcases eq_or_collision h with h | h
  · exact absurd h this
  · exact h

/-- One recorded leafHash cannot validate under both constructions: for any
    leaves with 32-byte digests, a hash that is the content-only pre-hash of
    one and the path-bound pre-hash of another is a collision. -/
theorem no_dual_recorded {l l' : Leaf} (hl : l.digest.length = 32) (hl' : l'.digest.length = 32)
    {h : Bytes} (hc : h = contentLeafPre H l) (hp : h = pathLeafPre H l') : Collision H :=
  no_dual_leaf_hash (H := H) (p := l'.path) (d := l'.digest) (d' := l.digest) hl' hl
    (by simp only [contentLeafPre, pathLeafPre] at hc hp; rw [← hc, ← hp])

/-! ### 2. Mixed trees -/

def preOf (H : Bytes → Bytes) : Cons → Leaf → Bytes
  | .content => contentLeafPre H
  | .pathBound => pathLeafPre H

/-- What it means that construction `c` rebuilds the signed root. -/
def Rebuilds (H : Bytes → Bytes) (L : List Leaf) (s : Option Bytes) : Cons → Prop
  | .content => s = some (contentRoot H L)
  | .pathBound => pathRoot H L ≠ none ∧ s = pathRoot H L

theorem badDigest_of_length (L : List Leaf) (s : Option Bytes) (l : Leaf) (hl : l ∈ L)
    (hn : l.digest.length ≠ 32) : verify H L s = .badDigest := by
  have hne : L.isEmpty = false := by
    cases L with
    | nil => simp at hl
    | cons _ _ => rfl
  have hany : L.any (fun l => l.digest.length != 32) = true := by
    rw [List.any_eq_true]; exact ⟨l, hl, by simpa using hn⟩
  simp [verify, hne, hany]

/-- Every verdict of `accepted c` says: the list is non-empty, every digest is
    32 bytes, construction `c` rebuilds the signed root, and every recorded
    leafHash is `c`'s pre-hash. Nothing about the other construction is
    consulted. -/
theorem accepted_spec {L : List Leaf} {s : Option Bytes} {c : Cons}
    (h : verify H L s = .accepted c) :
    L ≠ [] ∧ (∀ l ∈ L, l.digest.length = 32) ∧ Rebuilds H L s c ∧
      recordedOk (preOf H c) L = true ∧ pathsDistinct L = true := by
  unfold verify at h
  have fin : ∀ (h0 : ¬ L.isEmpty = true) (h1 : ¬ (L.any fun l => l.digest.length != 32) = true),
      L ≠ [] ∧ ∀ l ∈ L, l.digest.length = 32 := by
    intro h0 h1
    refine ⟨by intro e; simp [e] at h0, ?_⟩
    have h1' : L.any (fun l => l.digest.length != 32) = false := by simpa using h1
    intro l hl
    have := List.any_eq_false.1 h1' l hl
    simpa using this
  split at h
  · exact absurd h (by simp)
  · rename_i h0
    split at h
    · exact absurd h (by simp)
    · rename_i h1
      obtain ⟨hne, hd⟩ := fin h0 h1
      split at h
      · exact absurd h (by simp)
      · rename_i h1b
        have hdist : pathsDistinct L = true := by simpa using h1b
        split at h
        · rename_i h2
          split at h
          · rename_i h3
            cases h
            exact ⟨hne, hd, (by show s = some (contentRoot H L); simpa using h2), h3, hdist⟩
          · exact absurd h (by simp)
        · rename_i h2
          split at h
          · rename_i h4
            split at h
            · rename_i h5
              cases h
              refine ⟨hne, hd, ⟨?_, ?_⟩, h5, hdist⟩
              · simpa using (Bool.and_eq_true_iff.1 h4).1
              · simpa using (Bool.and_eq_true_iff.1 h4).2
            · exact absurd h (by simp)
          · exact absurd h (by simp)

/-- Mixed trees refused: whatever construction rebuilds the root, a recorded
    leafHash that is not that construction's pre-hash makes verification fail
    (here: never `accepted` under that construction). -/
theorem mixed_recorded_refused {L : List Leaf} {s : Option Bytes} {c : Cons}
    (hbad : recordedOk (preOf H c) L = false) : verify H L s ≠ .accepted c := by
  intro h
  have := (accepted_spec h).2.2.2.1
  rw [hbad] at this
  exact Bool.false_ne_true this

/-- Under collision resistance the two constructions cannot both rebuild one
    root: "the construction that rebuilt the root" is well defined. -/
theorem rebuilds_unique (hs : Sized H) (hcr : ¬ Collision H) {L : List Leaf} {s : Option Bytes}
    (hne : L ≠ []) (hd : ∀ l ∈ L, l.digest.length = 32)
    (hc : Rebuilds H L s .content) (hp : Rebuilds H L s .pathBound) : False := by
  obtain ⟨hpn, hps⟩ := hp
  obtain ⟨r, hr⟩ : ∃ r, pathRoot H L = some r := by
    cases e : pathRoot H L with
    | none => exact absurd e hpn
    | some r => exact ⟨r, rfl⟩
  have hroot : contentRoot H L = r := by
    have := hc.symm.trans (hps.trans hr)
    simpa using this
  unfold pathRoot at hr
  by_cases hemp : L.any (fun l => l.path.isEmpty) = true
  · simp [hemp] at hr
  simp only [hemp, Bool.false_eq_true, ite_false, Option.some.injEq] at hr
  rw [← hr] at hroot
  unfold contentRoot at hroot
  rcases mth_inj' hs _ _ hroot with hseq | hcol
  · -- the first leaf of each sequence
    have hperm := sortByPath_perm L
    cases hsort : sortByPath L with
    | nil =>
      rw [hsort] at hperm
      exact hne (List.Perm.eq_nil hperm.symm)
    | cons l0 rest =>
      rw [hsort] at hseq hperm
      simp only [List.map_cons] at hseq
      cases hcn : canon ((lastWins L).map Leaf.digest) with
      | nil => rw [hcn] at hseq; simp at hseq
      | cons d0 more =>
        rw [hcn] at hseq
        simp only [List.map_cons, List.cons.injEq] at hseq
        have hl0 : l0 ∈ L := hperm.mem_iff.1 (List.mem_cons_self)
        have hd0 : d0 ∈ (lastWins L).map Leaf.digest := by
          rw [← mem_canon, hcn]; exact List.mem_cons_self
        have hd0' : d0.length = 32 := by
          obtain ⟨m, hm, hmd⟩ := List.mem_map.1 hd0
          have : m ∈ L := by
            have hsub : ∀ x, x ∈ lastWins L → x ∈ L := by
              intro x hx
              exact lastWins_mem L x hx
            exact hsub m hm
          rw [← hmd]; exact hd m this
        exact (no_dual_leaf_hash (H := H) (p := l0.path) (d := l0.digest) (d' := d0)
          (hd l0 hl0) hd0' (by simpa [contentPre, pathPre] using hseq.1)) |> hcr
  · exact hcr hcol

/-- Mixed trees refused, with the construction that rebuilt the root left
    open: if some construction rebuilds the root and a recorded leafHash is
    not its pre-hash, no construction is accepted. -/
theorem mixed_refused (hs : Sized H) (hcr : ¬ Collision H) {L : List Leaf} {s : Option Bytes}
    (hne : L ≠ []) (hd : ∀ l ∈ L, l.digest.length = 32) {c : Cons}
    (hc : Rebuilds H L s c) (hbad : recordedOk (preOf H c) L = false) (c' : Cons) :
    verify H L s ≠ .accepted c' := by
  intro h
  obtain ⟨_, _, hr', hrec', _⟩ := accepted_spec h
  by_cases hcc : c = c'
  · subst hcc
    rw [hbad] at hrec'
    exact Bool.false_ne_true hrec'
  · cases c <;> cases c'
    · exact hcc rfl
    · exact rebuilds_unique hs hcr hne hd hc hr'
    · exact rebuilds_unique hs hcr hne hd hr' hc
    · exact hcc rfl

/-- The concrete mixed tree: one leaf recorded under the content-only
    construction and another under the path-bound one is never accepted. -/
theorem no_dual_recorded_mixed (hcr : ¬ Collision H) {L : List Leaf} {s : Option Bytes}
    (hd : ∀ l ∈ L, l.digest.length = 32) {l1 l2 : Leaf} (h1 : l1 ∈ L) (h2 : l2 ∈ L)
    (r1 : l1.recorded = some (contentLeafPre H l1)) (r2 : l2.recorded = some (pathLeafPre H l2))
    (c : Cons) : verify H L s ≠ .accepted c := by
  intro h
  obtain ⟨_, _, _, hrec, _⟩ := accepted_spec h
  have key : ∀ l ∈ L, ∀ x, l.recorded = some x → x = preOf H c l := by
    intro l hl x hx
    have := List.all_eq_true.1 hrec l hl
    simp only [hx, beq_iff_eq] at this
    exact this
  cases c
  · have := key l2 h2 _ r2
    exact hcr (no_dual_recorded (h := pathLeafPre H l2) (hd l2 h2) (hd l2 h2) this rfl)
  · have := key l1 h1 _ r1
    exact hcr (no_dual_recorded (h := contentLeafPre H l1) (hd l1 h1) (hd l1 h1) rfl this)

/-! ### 3. Soundness -/

/-- Content-only soundness. If the signer built the root from the digest
    list `D` and verification accepts the leaves under the content-only
    construction, the digests the leaves record (after the path-to-digest
    map) are exactly the members of `D`, or the hash has a collision. -/
theorem content_sound (hs : Sized H) {L : List Leaf} {D : List Bytes}
    (h : verify H L (some (mth H ((canon D).map (contentPre H)))) = .accepted .content) :
    (∀ x, x ∈ (lastWins L).map Leaf.digest ↔ x ∈ D) ∨ Collision H := by
  obtain ⟨_, _, hr, _⟩ := accepted_spec h
  have hr : some (mth H ((canon D).map (contentPre H))) = some (contentRoot H L) := hr
  have hr := Option.some.inj hr
  unfold contentRoot at hr
  rcases mth_inj' hs _ _ hr.symm with hseq | hc
  · rcases map_inj_or_collision _ _ hseq with hc | hc
    · left
      intro x
      rw [← mem_canon, ← mem_canon (ds := D), hc]
    · exact Or.inr hc
  · exact Or.inr hc

/-- Content-only soundness with no precondition on the caller: the guard is
    inside `verify`, so an accepted list has distinct paths and its digests
    are exactly the members of `D`, or the hash has a collision. -/
theorem content_sound_unconditional (hs : Sized H) {L : List Leaf} {D : List Bytes}
    (h : verify H L (some (mth H ((canon D).map (contentPre H)))) = .accepted .content) :
    (∀ x, x ∈ L.map Leaf.digest ↔ x ∈ D) ∨ Collision H := by
  have hdist := (accepted_spec h).2.2.2.2
  rcases content_sound hs h with h' | h'
  · left; rwa [lastWins_of_distinct L hdist] at h'
  · exact Or.inr h'

/-- Path-bound soundness. If the signer built the root from the (path,
    digest) sequence `S` (32-byte digests) and verification accepts the
    leaves under the path-bound construction, then the leaves' (path, digest)
    pairs are a permutation of `S`: the same multiset, so no pair added,
    dropped, repeated or re-bound to another path; or the hash collides. -/
theorem pathBound_sound (hs : Sized H) {L : List Leaf} {S : List (Bytes × Bytes)}
    (hS : ∀ q ∈ S, q.2.length = 32)
    (h : verify H L (some (mth H (S.map (fun q => pathPre H q.1 q.2)))) = .accepted .pathBound) :
    (L.map (fun l => (l.path, l.digest))).Perm S ∨ Collision H := by
  obtain ⟨_, hd, ⟨hpn, hps⟩, _⟩ := accepted_spec h
  obtain ⟨r, hr⟩ : ∃ r, pathRoot H L = some r := by
    cases e : pathRoot H L with
    | none => exact absurd e hpn
    | some r => exact ⟨r, rfl⟩
  rw [hr] at hps
  have hps := Option.some.inj hps
  unfold pathRoot at hr
  by_cases hemp : L.any (fun l => l.path.isEmpty) = true
  · simp [hemp] at hr
  simp only [hemp, Bool.false_eq_true, ite_false, Option.some.injEq] at hr
  rw [← hr] at hps
  rcases mth_inj' hs _ _ hps with hseq | hc
  · -- hseq : S-sequence of pre-hashes = sorted leaves' pre-hashes
    have hmap : ∀ (A : List (Bytes × Bytes)) (B : List Leaf),
        (∀ q ∈ A, q.2.length = 32) → (∀ l ∈ B, l.digest.length = 32) →
        A.map (fun q => pathPre H q.1 q.2) = B.map (fun l => pathPre H l.path l.digest) →
        A = B.map (fun l => (l.path, l.digest)) ∨ Collision H := by
      intro A
      induction A with
      | nil =>
        intro B _ _ hm
        cases B with
        | nil => exact Or.inl rfl
        | cons _ _ => simp at hm
      | cons a as ih =>
        intro B hA hB hm
        cases B with
        | nil => simp at hm
        | cons b bs =>
          simp only [List.map_cons, List.cons.injEq] at hm
          have ha := hA a (List.mem_cons_self)
          have hb := hB b (List.mem_cons_self)
          rcases eq_or_collision (H := H) (x := pathPreimage a.1 a.2) (y := pathPreimage b.path b.digest) hm.1 with he | hc
          · have := pathPreimage_inj ha hb he
            rcases ih bs (fun q hq => hA q (List.mem_cons_of_mem _ hq))
              (fun l hl => hB l (List.mem_cons_of_mem _ hl)) hm.2 with hr | hc
            · left
              simp only [List.map_cons]
              rw [hr]
              exact congrArg (· :: _) (Prod.ext this.1 this.2)
            · exact Or.inr hc
          · exact Or.inr hc
    have hdsort : ∀ l ∈ sortByPath L, l.digest.length = 32 := fun l hl =>
      hd l ((sortByPath_perm L).mem_iff.1 hl)
    rcases hmap S (sortByPath L) hS hdsort hseq with he | hc
    · left
      have := (sortByPath_perm L).map (fun l => (l.path, l.digest))
      rw [he]
      exact this.symm
    · exact Or.inr hc
  · exact Or.inr hc

/-! ### 4. The 34-byte confusion attack -/

/-- The confusable string of #19523: path `p`, a NUL, and the 32-byte digest
    `d`. -/
def confusable (p d : Bytes) : Bytes := p ++ [0] ++ d

/-- Why the length check exists: with no length check, the content-only
    leaf of the "digest" `p ‖ 0x00 ‖ d` is exactly the path-bound leaf of
    `(p, d)`, for every hash. -/
theorem confusion_coincides (p d : Bytes) : contentPre H (confusable p d) = pathPre H p d := rfl

/-- The attack is refused: a leaf carrying the confusable string as its
    digest is longer than 32 bytes, so the verifier answers `badDigest`
    whatever the signed root, the recorded hashes and the hash function.
    With `p = "a"` the string is the 34 bytes of the tests. -/
theorem confusable_refused (p d : Bytes) (hd : d.length = 32) (path : Bytes) (rec : Option Bytes)
    (s : Option Bytes) :
    verify H [⟨path, confusable p d, rec⟩] s = .badDigest := by
  apply badDigest_of_length _ _ ⟨path, confusable p d, rec⟩ (List.mem_cons_self)
  simp [confusable, hd]

/-! ### 5. Non-vacuity -/

/-- A content-only tree built the way the producer builds it verifies. -/
theorem content_complete {L : List Leaf} (hne : L ≠ []) (hd : ∀ l ∈ L, l.digest.length = 32)
    (hdist : pathsDistinct L = true) (hrec : recordedOk (contentLeafPre H) L = true) :
    verify H L (some (contentRoot H L)) = .accepted .content := by
  have hn : L.isEmpty = false := by cases L with | nil => exact absurd rfl hne | cons _ _ => rfl
  have ha : L.any (fun l => l.digest.length != 32) = false := by
    rw [List.any_eq_false]; intro l hl; simpa using hd l hl
  simp [verify, hn, ha, hdist, hrec]

/-- A legacy path-bound tree verifies, given collision resistance (needed
    only so the content-only reconstruction cannot coincide with it). -/
theorem pathBound_complete (hs : Sized H) (hcr : ¬ Collision H) {L : List Leaf} {r : Bytes}
    (hne : L ≠ []) (hd : ∀ l ∈ L, l.digest.length = 32)
    (hdist : pathsDistinct L = true) (hr : pathRoot H L = some r)
    (hrec : recordedOk (pathLeafPre H) L = true) :
    verify H L (some r) = .accepted .pathBound := by
  have hn : L.isEmpty = false := by cases L with | nil => exact absurd rfl hne | cons _ _ => rfl
  have ha : L.any (fun l => l.digest.length != 32) = false := by
    rw [List.any_eq_false]; intro l hl; simpa using hd l hl
  have hnc : (some r == some (contentRoot H L)) = false := by
    cases hh : (some r == some (contentRoot H L))
    · rfl
    · have heq : some r = some (contentRoot H L) := by simpa using hh
      exact (rebuilds_unique hs hcr hne hd heq ⟨by rw [hr]; simp, by rw [hr]⟩).elim
  simp [verify, hn, ha, hdist, hnc, hr, hrec]

/-! ### Duplicate paths: the guard is `verify`'s own -/

/-- A repeated path is refused inside `verify`, whatever the hash, the root
    and the recorded hashes. Before the guard (the code at #19523) a repeated
    path let an earlier leaf's digest sit under no root and the call return
    nil: the path-to-digest map keeps the last digest. `product` and
    `material` still refuse repeated paths first, for an earlier and more
    specific error. -/
-- cite: plugins/attestors/product/product.go:1026-1032 sha256:b3f28ac8419e959e33b1f9f519d8b49abbdd83a4c26bc089ad858100167aced2
-- cite: plugins/attestors/material/material.go:798-804 sha256:c03df3511534bddce14306ea3f1aba1684fbb4a00ab9e02431d030d99641b6f7
theorem dup_path_refused {L : List Leaf} (s : Option Bytes) (hd : ∀ l ∈ L, l.digest.length = 32)
    (hdup : ¬ pathsDistinct L = true) : verify H L s = .dupPath := by
  have hn : L.isEmpty = false := by
    cases L with
    | nil => exact absurd rfl hdup
    | cons _ _ => rfl
  have ha : L.any (fun l => l.digest.length != 32) = false := by
    rw [List.any_eq_false]; intro l hl; simpa using hd l hl
  have hb : (!pathsDistinct L) = true := by simpa using hdup
  simp [verify, hn, ha, hb]

end InlineLeaves
