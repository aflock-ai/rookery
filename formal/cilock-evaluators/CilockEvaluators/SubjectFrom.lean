-- cite: attestation/policy/policy.go:814-819 sha256:635b6dfd9fd83c33758af424740383b15b47032fd5ca40b5348e08246cac357c
/-
  CilockEvaluators.SubjectFrom: an external keyed by evidence.

  A stock external (`Gate.external`) is searched by the verify's subjects and
  passes when ANY candidate passes. Asked "was the program each scan ran built
  by main", that is the wrong question: one passing build vouches for every
  scan, so a push carrying a clean scan by the candidate's own program beside
  a failing scan by the trusted one passes the step on the first and the
  external on the second (`naive_admits_mix`).

  A `subjectFrom` external (attestation/policy/external_subject_from.go) is
  decided after the steps, per passed collection of its step, keyed by the
  sha256 that collection recorded. A collection stays passed only with a
  candidate build admitted for ITS OWN key: signed, of the named collection
  and type, by an allowed functionary, recording the key as the digest of the
  named product, passing the external's rego, from a commit the caller
  answers reachable from main. The step passes iff some collection stays.

  A question the engine cannot answer is a refusal, never a verdict: no
  reachability answer for the verify, a reachability error, or a source error.

  Policies with no subjectFrom external are unchanged: `Gate.verify` is their
  model. Signatures, the producer index and the search enter as inputs, as
  in the rest of this package.
-/

namespace CilockEvaluators.SubjectFrom

/-- A passed or rejected collection of the external's step: `gate` is the
step gate's verdict, `key` the 64-hex sha256 at the external's path (none:
absent, malformed, or the attestor appears other than once). `ctx` names what
the external's rego reads of it as input.collection: two collections with the
same `ctx` look the same to the rego. `servedFailed`: the external declares
servedMain and the verifier could not answer for this collection's main. -/
structure Coll where
  gate : Bool
  key : Option String
  ctx : Nat
  servedFailed : Bool
  deriving DecidableEq, Repr

/-- A candidate build found for a key. `verified`: the signature verified and
the signed subject is the producer root searched. `product`: the digest the
signed products record under the external's product (none: none, or more
than one). `inventoryRead`: a detached product list the build names could be
read (an inline one always can). `reachable`: the caller's answer for its
commit (none: an error). `regoDenies`: the collection contents (`Coll.ctx`)
for which the external's rego, given the build and that collection, denies. -/
structure Build where
  verified : Bool
  named : Bool
  typed : Bool
  signerAllowed : Bool
  inventoryRead : Bool
  product : Option String
  commitOk : Bool
  regoDenies : List Nat
  reachable : Option Bool
  deriving DecidableEq, Repr

inductive Cand where
  | admitted
  | rejected
  | refused
  deriving DecidableEq, Repr

-- cite: attestation/policy/external_subject_from.go:583-658 sha256:f8fb3c2a6acb803c6f4de3a2d747820f914bcc395850978a6efb7919d26b5373
-- cite: attestation/policy/external_subject_from.go:426-453 sha256:558c215fbe7b2a2dd1e729fca724173856ff7a96f557485c24d05dd8ca8b53ef
/-- One candidate for one collection, in the order the engine checks: the
checks that do not read the collection (subjectFromSearch), then the
external's rego with the collection as input.collection and reachability
(subjectFromAdmits). -/
def judge (k : String) (ctx : Nat) (b : Build) : Cand :=
  if !b.verified || !b.named || !b.typed || !b.signerAllowed then .rejected
  else if !b.inventoryRead then .refused
  else if b.product != some k then .rejected
  else if !b.commitOk || b.regoDenies.contains ctx then .rejected
  else match b.reachable with
    | none => .refused
    | some true => .admitted
    | some false => .rejected

/-- The checks subjectFromSearch makes, which do not read the collection. -/
def staticOk (k : String) (b : Build) : Bool :=
  b.verified && b.named && b.typed && b.signerAllowed && b.inventoryRead && b.product == some k && b.commitOk

inductive Out where
  | passed
  | rejected
  | refused
  deriving DecidableEq, Repr

-- cite: attestation/policy/external_subject_from.go:342-398 sha256:1df4847107f83dfced389f9dc502a95df104ec44f710325d8079e8eca0ad1471
-- cite: attestation/policy/external_subject_from.go:460-488 sha256:f297c97045d0c8c83a53a6175ee50c622055fe5d59af099717de953ab374ee63
/-- applySubjectFrom for one passed collection. `search k` is the candidates
the producer index and search return for `k` (none: a source error). -/
def collOut (search : String → Option (List Build)) (c : Coll) : Out :=
  match c.key with
  | none => .rejected
  | some k =>
    match search k with
    | none => .refused
    | some bs =>
      -- The verifier is asked about the main only when some build passed
      -- the checks that do not read the collection.
      if c.servedFailed && bs.any (staticOk k) then .refused
      else if bs.any (fun b => judge k c.ctx b == .refused) then .refused
      else if bs.any (fun b => judge k c.ctx b == .admitted) then .passed
      else .rejected

inductive Result where
  | refused
  | result (pass : Bool)
  deriving DecidableEq, Repr

/-- The step under the external: only collections the gate passed are held
to it; a verify with no reachability answer refuses. -/
def verify (hasReach : Bool) (search : String → Option (List Build)) (cs : List Coll) : Result :=
  if !hasReach then .refused
  else
    let outs := (cs.filter (·.gate)).map (collOut search)
    if outs.any (· == .refused) then .refused
    else .result (outs.any (· == .passed))

/-- The once-per-release reading the design rejected: the step passes on some
collection and the external on some (possibly other) collection's key. -/
def naive (search : String → Option (List Build)) (cs : List Coll) : Bool :=
  cs.any (·.gate) &&
    cs.any fun c => match c.key with
      | none => false
      | some k => match search k with
        | none => false
        | some bs => bs.any fun b => judge k c.ctx b == .admitted

/-! ## Soundness -/

/-- An admitted candidate is a verified, named, typed build by an allowed
signer, recording exactly the key under the product, passing rego, from a
commit answered reachable from main. -/
theorem judge_admitted {k : String} {ctx : Nat} {b : Build} (h : judge k ctx b = .admitted) :
    b.verified = true ∧ b.named = true ∧ b.typed = true ∧ b.signerAllowed = true ∧
      b.inventoryRead = true ∧ b.product = some k ∧ b.commitOk = true ∧ b.regoDenies.contains ctx = false ∧
      b.reachable = some true := by
  unfold judge at h
  split at h
  · cases h
  · rename_i h1
    split at h
    · cases h
    · rename_i h0
      split at h
      · cases h
      · rename_i h2
        split at h
        · cases h
        · rename_i h3
          simp only [Bool.or_eq_true, Bool.not_eq_true', not_or, Bool.not_eq_false] at h1 h3
          obtain ⟨h3a, h3b⟩ := h3
          simp only [Bool.not_eq_true] at h3b
          simp only [Bool.not_eq_true', Bool.not_eq_false] at h0
          simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h2
          split at h <;> simp_all

/-- **sound.** A passing step has a collection the gate passed whose OWN key
has a build admitted with the external's rego reading THAT collection. -/
theorem sound (hasReach : Bool) (search : String → Option (List Build)) (cs : List Coll)
    (h : verify hasReach search cs = .result true) :
    ∃ c ∈ cs, c.gate = true ∧ ∃ k, c.key = some k ∧ ∃ bs, search k = some bs ∧
      ∃ b ∈ bs, judge k c.ctx b = .admitted := by
  unfold verify at h
  split at h
  · cases h
  · simp only at h
    split at h
    · cases h
    · simp only [Result.result.injEq, List.any_eq_true, List.mem_map, List.mem_filter,
        beq_iff_eq] at h
      obtain ⟨o, ⟨c, ⟨hc, hg⟩, hco⟩, ho⟩ := h
      subst ho
      refine ⟨c, hc, hg, ?_⟩
      unfold collOut at hco
      split at hco
      · cases hco
      · rename_i k hk
        split at hco
        · cases hco
        · rename_i bs hbs
          split at hco
          · cases hco
          · split at hco
            · cases hco
            · split at hco
              · rename_i hadm
                simp only [List.any_eq_true, beq_iff_eq] at hadm
                exact ⟨k, hk, bs, hbs, hadm⟩
              · cases hco

/-- Without a reachability answer the external is never decided. -/
theorem no_reach_refuses (search : String → Option (List Build)) (cs : List Coll) :
    verify false search cs = .refused := by
  simp [verify]

/-- A source error on a gated collection's key is a refusal. -/
theorem source_error_refuses (search : String → Option (List Build)) (cs : List Coll)
    (c : Coll) (k : String) (hc : c ∈ cs) (hg : c.gate = true) (hk : c.key = some k)
    (hs : search k = none) : verify true search cs = .refused := by
  unfold verify
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have : ((cs.filter (·.gate)).map (collOut search)).any (· == .refused) = true := by
    simp only [List.any_eq_true, List.mem_map, List.mem_filter, beq_iff_eq]
    exact ⟨.refused, ⟨c, ⟨hc, hg⟩, by simp [collOut, hk, hs]⟩, rfl⟩
  simp [this]

/-! ## Vectors (the attacker's side, as the Go tests run them) -/

def trusted : String := "7a"
def cand : String := "8b"

def goodBuild : Build := ⟨true, true, true, true, true, some trusted, true, [], some true⟩

/-- The index finds `goodBuild` for the trusted digest and nothing else. -/
def idx (bs : List Build) : String → Option (List Build) :=
  fun k => if k = trusted then some bs else some []

def clean : Coll := ⟨true, some cand, 0, false⟩
def dirty : Coll := ⟨false, some trusted, 0, false⟩

/-- **The mix.** A clean scan by the candidate's program beside a failing scan
by the trusted one: the once-per-release reading passes it; per collection it
fails. -/
theorem naive_admits_mix : naive (idx [goodBuild]) [clean, dirty] = true := by decide

theorem mix_refused : verify true (idx [goodBuild]) [clean, dirty] = .result false := by decide

/-- One good scan passes. -/
theorem trusted_scan_passes : verify true (idx [goodBuild]) [⟨true, some trusted, 0, false⟩] = .result true := by
  decide

/-- Each untrusted build, alone, leaves a trusted-looking scan rejected. -/
theorem untrusted_builds_refused :
    -- signed by another key
    verify true (idx [{ goodBuild with signerAllowed := false }]) [⟨true, some trusted, 0, false⟩] = .result false ∧
    -- another workflow's collection
    verify true (idx [{ goodBuild with named := false }]) [⟨true, some trusted, 0, false⟩] = .result false ∧
    -- the digest is an auxiliary product: `jade` records another digest
    verify true (idx [{ goodBuild with product := some cand }]) [⟨true, some trusted, 0, false⟩] = .result false ∧
    -- the build's signed subject is another root
    verify true (idx [{ goodBuild with verified := false }]) [⟨true, some trusted, 0, false⟩] = .result false ∧
    -- a commit not reachable from main
    verify true (idx [{ goodBuild with reachable := some false }]) [⟨true, some trusted, 0, false⟩] = .result false ∧
    -- the reachability question erred: refused, not failed
    verify true (idx [{ goodBuild with reachable := none }]) [⟨true, some trusted, 0, false⟩] = .refused ∧
    -- the build's detached product list could not be read: refused, not failed
    verify true (idx [{ goodBuild with inventoryRead := false }]) [⟨true, some trusted, 0, false⟩] = .refused := by
  decide

/-- **Rule 2 per collection.** The release's rego requires the collection it is
asked about to have a bound base (ctx 2: bound, ctx 1: not). A trusted scan
with an unbound base beside a bound scan with no build fails: the rego reads
the trusted scan, not the bound one. -/
def needsBound : Build := { goodBuild with regoDenies := [1] }
def trustedUnbound : Coll := ⟨true, some trusted, 1, false⟩
def boundUntrusted : Coll := ⟨true, some cand, 2, false⟩

theorem rule2_mix_refused :
    verify true (idx [needsBound]) [trustedUnbound, boundUntrusted] = .result false ∧
    verify true (idx [needsBound]) [⟨true, some trusted, 2, false⟩] = .result true := by
  decide

/-! ## Several externals on one step -/

-- cite: attestation/policy/external_subject_from.go:260-304 sha256:3df8c303fc5d25bd344b6eaf6dad8a91994d6e4af224d1da5399b5c269c45166
-- cite: attestation/policy/external_subject_from.go:309-330 sha256:93377ac37030b35bfb0dd97a080b57020428abf57fa7e4aa6405120bb30bd6ba
/-- Every subjectFrom external on a step judges the collections the steps
left; a collection stays only if each admits it (applySubjectFrom). -/
def collOutAll (es : List (String → Option (List Build))) (c : Coll) : Out :=
  let outs := es.map fun s => collOut s c
  if outs.any (· == .refused) then .refused
  else if outs.all (· == .passed) then .passed
  else .rejected

def verifyAll (hasReach : Bool) (es : List (String → Option (List Build))) (cs : List Coll) : Result :=
  -- With no subjectFrom external the reachability answer is never asked for.
  if !hasReach && !es.isEmpty then .refused
  else
    let outs := (cs.filter (·.gate)).map (collOutAll es)
    if outs.any (· == .refused) then .refused
    else .result (outs.any (· == .passed))

theorem collOutAll_congr {es₁ es₂ : List (String → Option (List Build))}
    (h : ∀ e, e ∈ es₁ ↔ e ∈ es₂) (c : Coll) : collOutAll es₁ c = collOutAll es₂ c := by
  have hany : ∀ p : Out → Bool,
      (es₁.map fun s => collOut s c).any p = (es₂.map fun s => collOut s c).any p := by
    intro p
    apply Bool.eq_iff_iff.mpr
    simp only [List.any_eq_true, List.mem_map]
    constructor
    · rintro ⟨o, ⟨s, hs, rfl⟩, ho⟩; exact ⟨_, ⟨s, (h s).1 hs, rfl⟩, ho⟩
    · rintro ⟨o, ⟨s, hs, rfl⟩, ho⟩; exact ⟨_, ⟨s, (h s).2 hs, rfl⟩, ho⟩
  have hall : ∀ p : Out → Bool,
      (es₁.map fun s => collOut s c).all p = (es₂.map fun s => collOut s c).all p := by
    intro p
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true, List.mem_map]
    constructor
    · rintro hx o ⟨s, hs, rfl⟩; exact hx _ ⟨s, (h s).2 hs, rfl⟩
    · rintro hx o ⟨s, hs, rfl⟩; exact hx _ ⟨s, (h s).1 hs, rfl⟩
  simp only [collOutAll, hany, hall]

/-- **Name-order independence.** The verdict depends on which externals hold
the step, never on the order they are named in. -/
theorem verifyAll_order (hasReach : Bool) {es₁ es₂ : List (String → Option (List Build))}
    (h : ∀ e, e ∈ es₁ ↔ e ∈ es₂) (cs : List Coll) :
    verifyAll hasReach es₁ cs = verifyAll hasReach es₂ cs := by
  have : collOutAll es₁ = collOutAll es₂ := funext (collOutAll_congr h)
  have he : es₁.isEmpty = es₂.isEmpty := by
    cases es₁ with
    | nil =>
      cases es₂ with
      | nil => rfl
      | cons e _ => exact absurd ((h e).2 List.mem_cons_self) (by simp)
    | cons e _ =>
      cases es₂ with
      | nil => exact absurd ((h e).1 List.mem_cons_self) (by simp)
      | cons _ _ => rfl
  simp only [verifyAll, this, he]

/-- A collection one external rejects is rejected, whichever external comes
first: the strict one denies unbound bases, the lenient one does not. -/
theorem strict_beside_lenient :
    verifyAll true [idx [needsBound], idx [goodBuild]] [trustedUnbound] = .result false ∧
    verifyAll true [idx [goodBuild], idx [needsBound]] [trustedUnbound] = .result false := by
  decide

/-- With no subjectFrom external the step is what the steps left, whatever
the reachability answer. -/
theorem no_externals_keep_the_step (hasReach : Bool) (cs : List Coll) :
    verifyAll hasReach [] cs = .result (cs.any (·.gate)) := by
  cases hasReach <;> simp [verifyAll, collOutAll, List.any_map, Function.comp_def, List.any_filter]

/-- A served-main question the verifier could not answer is a refusal. -/
theorem served_error_refuses :
    verify true (idx [goodBuild]) [⟨true, some trusted, 0, true⟩] = .refused ∧
    -- with no build left to ask about, the scan is rejected, not refused
    verify true (idx [{ goodBuild with signerAllowed := false }]) [⟨true, some trusted, 0, true⟩] = .result false := by
  decide

end CilockEvaluators.SubjectFrom
