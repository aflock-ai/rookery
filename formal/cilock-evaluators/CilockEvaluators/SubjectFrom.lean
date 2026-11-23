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
absent, malformed, or the attestor appears other than once). -/
structure Coll where
  gate : Bool
  key : Option String
  deriving DecidableEq, Repr

/-- A candidate build found for a key. `verified`: the signature verified and
the signed subject is the producer root searched. `product`: the digest the
signed products record under the external's product (none: none, or more
than one). `inventoryRead`: a detached product list the build names could be
read (an inline one always can). `reachable`: the caller's answer for its
commit (none: an error). -/
structure Build where
  verified : Bool
  named : Bool
  typed : Bool
  signerAllowed : Bool
  inventoryRead : Bool
  product : Option String
  commitOk : Bool
  rego : Bool
  reachable : Option Bool
  deriving DecidableEq, Repr

inductive Cand where
  | admitted
  | rejected
  | refused
  deriving DecidableEq, Repr

-- cite: attestation/policy/external_subject_from.go:341-429 sha256:d41d5756c1b11bc4d193322970c24abd0c22bc49141310da2a13a5ca0d5387f5
/-- subjectFromSearch, one candidate, in the order the engine checks. -/
def judge (k : String) (b : Build) : Cand :=
  if !b.verified || !b.named || !b.typed || !b.signerAllowed then .rejected
  else if !b.inventoryRead then .refused
  else if b.product != some k then .rejected
  else if !b.commitOk || !b.rego then .rejected
  else match b.reachable with
    | none => .refused
    | some true => .admitted
    | some false => .rejected

inductive Out where
  | passed
  | rejected
  | refused
  deriving DecidableEq, Repr

-- cite: attestation/policy/external_subject_from.go:196-259 sha256:9ca8e74ca4a29a63face402749a48ae56a2edd3ed10c663f6f34709cd1502715
/-- applySubjectFrom for one passed collection. `search k` is the candidates
the producer index and search return for `k` (none: a source error). -/
def collOut (search : String → Option (List Build)) (c : Coll) : Out :=
  match c.key with
  | none => .rejected
  | some k =>
    match search k with
    | none => .refused
    | some bs =>
      if bs.any (fun b => judge k b == .refused) then .refused
      else if bs.any (fun b => judge k b == .admitted) then .passed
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
        | some bs => bs.any fun b => judge k b == .admitted

/-! ## Soundness -/

/-- An admitted candidate is a verified, named, typed build by an allowed
signer, recording exactly the key under the product, passing rego, from a
commit answered reachable from main. -/
theorem judge_admitted {k : String} {b : Build} (h : judge k b = .admitted) :
    b.verified = true ∧ b.named = true ∧ b.typed = true ∧ b.signerAllowed = true ∧
      b.inventoryRead = true ∧ b.product = some k ∧ b.commitOk = true ∧ b.rego = true ∧ b.reachable = some true := by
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
          simp only [Bool.not_eq_true', Bool.not_eq_false] at h0
          simp only [bne_iff_ne, ne_eq, Decidable.not_not] at h2
          split at h <;> simp_all

/-- **sound.** A passing step has a collection the gate passed whose OWN key
has an admitted build. -/
theorem sound (hasReach : Bool) (search : String → Option (List Build)) (cs : List Coll)
    (h : verify hasReach search cs = .result true) :
    ∃ c ∈ cs, c.gate = true ∧ ∃ k, c.key = some k ∧ ∃ bs, search k = some bs ∧
      ∃ b ∈ bs, judge k b = .admitted := by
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

def goodBuild : Build := ⟨true, true, true, true, true, some trusted, true, true, some true⟩

/-- The index finds `goodBuild` for the trusted digest and nothing else. -/
def idx (bs : List Build) : String → Option (List Build) :=
  fun k => if k = trusted then some bs else some []

def clean : Coll := ⟨true, some cand⟩
def dirty : Coll := ⟨false, some trusted⟩

/-- **The mix.** A clean scan by the candidate's program beside a failing scan
by the trusted one: the once-per-release reading passes it; per collection it
fails. -/
theorem naive_admits_mix : naive (idx [goodBuild]) [clean, dirty] = true := by decide

theorem mix_refused : verify true (idx [goodBuild]) [clean, dirty] = .result false := by decide

/-- One good scan passes. -/
theorem trusted_scan_passes : verify true (idx [goodBuild]) [⟨true, some trusted⟩] = .result true := by
  decide

/-- Each untrusted build, alone, leaves a trusted-looking scan rejected. -/
theorem untrusted_builds_refused :
    -- signed by another key
    verify true (idx [{ goodBuild with signerAllowed := false }]) [⟨true, some trusted⟩] = .result false ∧
    -- another workflow's collection
    verify true (idx [{ goodBuild with named := false }]) [⟨true, some trusted⟩] = .result false ∧
    -- the digest is an auxiliary product: `jade` records another digest
    verify true (idx [{ goodBuild with product := some cand }]) [⟨true, some trusted⟩] = .result false ∧
    -- the build's signed subject is another root
    verify true (idx [{ goodBuild with verified := false }]) [⟨true, some trusted⟩] = .result false ∧
    -- a commit not reachable from main
    verify true (idx [{ goodBuild with reachable := some false }]) [⟨true, some trusted⟩] = .result false ∧
    -- the reachability question erred: refused, not failed
    verify true (idx [{ goodBuild with reachable := none }]) [⟨true, some trusted⟩] = .refused ∧
    -- the build's detached product list could not be read: refused, not failed
    verify true (idx [{ goodBuild with inventoryRead := false }]) [⟨true, some trusted⟩] = .refused := by
  decide

end CilockEvaluators.SubjectFrom
