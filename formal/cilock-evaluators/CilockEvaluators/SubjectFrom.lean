-- cite: attestation/policy/policy.go:824-829 sha256:635b6dfd9fd83c33758af424740383b15b47032fd5ca40b5348e08246cac357c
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

  The served-main question belongs to an external, not to a scan: each
  external that declares `servedMain` names its own path in the collection,
  so two externals on one step can ask about two different mains of the same
  scan. A verify with no served-main hook refuses every external that declares
  one, before anything is searched; a hook that errs refuses only where it was
  asked, by an external that declares the path it erred on, for a collection
  with a build left to ask about.

  Policies with no subjectFrom external are unchanged: `Gate.verify` is their
  model. Signatures, the producer index and the search enter as inputs, as
  in the rest of this package.
-/

namespace CilockEvaluators.SubjectFrom

/-- A passed or rejected collection of the external's step: `gate` is the
step gate's verdict, `key` the 64-hex sha256 at the external's path (none:
absent, malformed, or the attestor appears other than once). `ctx` names what
the external's rego reads of it as input.collection: two collections with the
same `ctx` look the same to the rego. `servedErrAt`: the servedMain paths
(numbered) at which the verifier's answer for the main this collection
records there errs. -/
structure Coll where
  gate : Bool
  key : Option String
  ctx : Nat
  servedErrAt : List Nat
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

-- cite: attestation/policy/external_subject_from.go:595-674 sha256:47046af5d36c3f10a10504a3976d99eed67f1ce7b085d99c90692584df642a34
-- cite: attestation/policy/external_subject_from.go:426-453 sha256:bc43ac57508b2c0b8efa52f82e336c9b60f1bf40feefc656773b7d28d7cfcef5
/-- One candidate for one collection, in the order the engine checks: the
checks that do not read the collection (subjectFromSearch), then the
external's rego with the collection as input.collection and reachability
(subjectFromAdmits). An algorithm cutoff (#25825) that drops refused signers
after the functionary check is not modelled: this is the verify without one. -/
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
/-- Whether the served-main question an external asks of `c` errs: the
external declares servedMain at path `p` (none: it declares none, and never
asks) and the answer for the main `c` records there errs. -/
def servedErrs (served : Option Nat) (c : Coll) : Bool :=
  match served with
  | none => false
  | some p => c.servedErrAt.contains p

/-- applySubjectFrom for one passed collection and one external. `search k`
is the candidates the producer index and search return for `k` (none: a
source error); `served` the external's servedMain path. -/
def collOut (search : String → Option (List Build)) (served : Option Nat) (c : Coll) : Out :=
  match c.key with
  | none => .rejected
  | some k =>
    match search k with
    | none => .refused
    | some bs =>
      -- The verifier is asked about the main only when some build passed
      -- the checks that do not read the collection.
      if servedErrs served c && bs.any (staticOk k) then .refused
      else if bs.any (fun b => judge k c.ctx b == .refused) then .refused
      else if bs.any (fun b => judge k c.ctx b == .admitted) then .passed
      else .rejected

inductive Result where
  | refused
  | result (pass : Bool)
  deriving DecidableEq, Repr

/-- The step under the external: only collections the gate passed are held
to it. A verify with no reachability answer refuses, and so does one with no
served-main hook when the external declares servedMain: both before any
collection is judged. -/
def verify (hasReach hasServed : Bool) (served : Option Nat) (search : String → Option (List Build))
    (cs : List Coll) : Result :=
  if !hasReach then .refused
  else if served.isSome && !hasServed then .refused
  else
    let outs := (cs.filter (·.gate)).map (collOut search served)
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
theorem sound (hasReach hasServed : Bool) (served : Option Nat) (search : String → Option (List Build))
    (cs : List Coll) (h : verify hasReach hasServed served search cs = .result true) :
    ∃ c ∈ cs, c.gate = true ∧ ∃ k, c.key = some k ∧ ∃ bs, search k = some bs ∧
      ∃ b ∈ bs, judge k c.ctx b = .admitted := by
  unfold verify at h
  split at h
  · cases h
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
theorem no_reach_refuses (hasServed : Bool) (served : Option Nat) (search : String → Option (List Build))
    (cs : List Coll) : verify false hasServed served search cs = .refused := by
  simp [verify]

/-- **No hook.** A verify with no served-main hook refuses an external that
declares servedMain whatever the collections are, none included: it is
refused before anything is searched, not when the question comes up. -/
theorem no_served_hook_refuses (p : Nat) (search : String → Option (List Build)) (cs : List Coll) :
    verify true false (some p) search cs = .refused := by
  simp [verify]

/-- An external that declares no servedMain never needs the hook. -/
theorem no_servedMain_needs_no_hook (search : String → Option (List Build)) (cs : List Coll) :
    verify true false none search cs = verify true true none search cs := by
  simp [verify]

/-- A source error on a gated collection's key is a refusal. -/
theorem source_error_refuses (served : Option Nat) (search : String → Option (List Build)) (cs : List Coll)
    (c : Coll) (k : String) (hc : c ∈ cs) (hg : c.gate = true) (hk : c.key = some k)
    (hs : search k = none) : verify true true served search cs = .refused := by
  unfold verify
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bool.and_false]
  have : ((cs.filter (·.gate)).map (collOut search served)).any (· == .refused) = true := by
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

def clean : Coll := ⟨true, some cand, 0, []⟩
def dirty : Coll := ⟨false, some trusted, 0, []⟩

/-- **The mix.** A clean scan by the candidate's program beside a failing scan
by the trusted one: the once-per-release reading passes it; per collection it
fails. -/
theorem naive_admits_mix : naive (idx [goodBuild]) [clean, dirty] = true := by decide

theorem mix_refused : verify true true none (idx [goodBuild]) [clean, dirty] = .result false := by decide

/-- One good scan passes. -/
theorem trusted_scan_passes : verify true true none (idx [goodBuild]) [⟨true, some trusted, 0, []⟩] = .result true := by
  decide

/-- Each untrusted build, alone, leaves a trusted-looking scan rejected. -/
theorem untrusted_builds_refused :
    -- signed by another key
    verify true true none (idx [{ goodBuild with signerAllowed := false }]) [⟨true, some trusted, 0, []⟩] = .result false ∧
    -- another workflow's collection
    verify true true none (idx [{ goodBuild with named := false }]) [⟨true, some trusted, 0, []⟩] = .result false ∧
    -- the digest is an auxiliary product: `jade` records another digest
    verify true true none (idx [{ goodBuild with product := some cand }]) [⟨true, some trusted, 0, []⟩] = .result false ∧
    -- the build's signed subject is another root
    verify true true none (idx [{ goodBuild with verified := false }]) [⟨true, some trusted, 0, []⟩] = .result false ∧
    -- a commit not reachable from main
    verify true true none (idx [{ goodBuild with reachable := some false }]) [⟨true, some trusted, 0, []⟩] = .result false ∧
    -- the reachability question erred: refused, not failed
    verify true true none (idx [{ goodBuild with reachable := none }]) [⟨true, some trusted, 0, []⟩] = .refused ∧
    -- the build's detached product list could not be read: refused, not failed
    verify true true none (idx [{ goodBuild with inventoryRead := false }]) [⟨true, some trusted, 0, []⟩] = .refused := by
  decide

/-- **Rule 2 per collection.** The release's rego requires the collection it is
asked about to have a bound base (ctx 2: bound, ctx 1: not). A trusted scan
with an unbound base beside a bound scan with no build fails: the rego reads
the trusted scan, not the bound one. -/
def needsBound : Build := { goodBuild with regoDenies := [1] }
def trustedUnbound : Coll := ⟨true, some trusted, 1, []⟩
def boundUntrusted : Coll := ⟨true, some cand, 2, []⟩

theorem rule2_mix_refused :
    verify true true none (idx [needsBound]) [trustedUnbound, boundUntrusted] = .result false ∧
    verify true true none (idx [needsBound]) [⟨true, some trusted, 2, []⟩] = .result true := by
  decide

/-! ## Several externals on one step -/

-- cite: attestation/policy/external_subject_from.go:260-304 sha256:3df8c303fc5d25bd344b6eaf6dad8a91994d6e4af224d1da5399b5c269c45166
-- cite: attestation/policy/external_subject_from.go:309-330 sha256:93377ac37030b35bfb0dd97a080b57020428abf57fa7e4aa6405120bb30bd6ba
/-- One subjectFrom external on the step: its candidate search and the
servedMain path it declares (none: it declares none). -/
structure Ext where
  search : String → Option (List Build)
  served : Option Nat

/-- Every subjectFrom external on a step judges the collections the steps
left; a collection stays only if each admits it (applySubjectFrom). Each asks
its own served-main question, at its own path. -/
def collOutAll (es : List Ext) (c : Coll) : Out :=
  let outs := es.map fun e => collOut e.search e.served c
  if outs.any (· == .refused) then .refused
  else if outs.all (· == .passed) then .passed
  else .rejected

def verifyAll (hasReach hasServed : Bool) (es : List Ext) (cs : List Coll) : Result :=
  -- With no subjectFrom external the reachability answer is never asked for,
  -- and the served-main hook only by an external that declares servedMain.
  if !hasReach && !es.isEmpty then .refused
  else if !hasServed && es.any (·.served.isSome) then .refused
  else
    let outs := (cs.filter (·.gate)).map (collOutAll es)
    if outs.any (· == .refused) then .refused
    else .result (outs.any (· == .passed))

theorem collOutAll_congr {es₁ es₂ : List Ext}
    (h : ∀ e, e ∈ es₁ ↔ e ∈ es₂) (c : Coll) : collOutAll es₁ c = collOutAll es₂ c := by
  have hany : ∀ p : Out → Bool,
      (es₁.map fun e => collOut e.search e.served c).any p = (es₂.map fun e => collOut e.search e.served c).any p := by
    intro p
    apply Bool.eq_iff_iff.mpr
    simp only [List.any_eq_true, List.mem_map]
    constructor
    · rintro ⟨o, ⟨s, hs, rfl⟩, ho⟩; exact ⟨_, ⟨s, (h s).1 hs, rfl⟩, ho⟩
    · rintro ⟨o, ⟨s, hs, rfl⟩, ho⟩; exact ⟨_, ⟨s, (h s).2 hs, rfl⟩, ho⟩
  have hall : ∀ p : Out → Bool,
      (es₁.map fun e => collOut e.search e.served c).all p = (es₂.map fun e => collOut e.search e.served c).all p := by
    intro p
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true, List.mem_map]
    constructor
    · rintro hx o ⟨s, hs, rfl⟩; exact hx _ ⟨s, (h s).2 hs, rfl⟩
    · rintro hx o ⟨s, hs, rfl⟩; exact hx _ ⟨s, (h s).1 hs, rfl⟩
  simp only [collOutAll, hany, hall]

/-- **Name-order independence.** The verdict depends on which externals hold
the step, never on the order they are named in. -/
theorem verifyAll_order (hasReach hasServed : Bool) {es₁ es₂ : List Ext}
    (h : ∀ e, e ∈ es₁ ↔ e ∈ es₂) (cs : List Coll) :
    verifyAll hasReach hasServed es₁ cs = verifyAll hasReach hasServed es₂ cs := by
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
  have hs : es₁.any (·.served.isSome) = es₂.any (·.served.isSome) := by
    apply Bool.eq_iff_iff.mpr
    simp only [List.any_eq_true]
    constructor
    · rintro ⟨e, he, hx⟩; exact ⟨e, (h e).1 he, hx⟩
    · rintro ⟨e, he, hx⟩; exact ⟨e, (h e).2 he, hx⟩
  simp only [verifyAll, this, he, hs]

/-- An external with no servedMain. -/
def plain (search : String → Option (List Build)) : Ext := ⟨search, none⟩

/-- A collection one external rejects is rejected, whichever external comes
first: the strict one denies unbound bases, the lenient one does not. -/
theorem strict_beside_lenient :
    verifyAll true true [plain (idx [needsBound]), plain (idx [goodBuild])] [trustedUnbound] = .result false ∧
    verifyAll true true [plain (idx [goodBuild]), plain (idx [needsBound])] [trustedUnbound] = .result false := by
  decide

/-- With no subjectFrom external the step is what the steps left, whatever
the reachability and served-main answers. -/
theorem no_externals_keep_the_step (hasReach hasServed : Bool) (cs : List Coll) :
    verifyAll hasReach hasServed [] cs = .result (cs.any (·.gate)) := by
  cases hasReach <;> cases hasServed <;>
    simp [verifyAll, collOutAll, List.any_map, Function.comp_def, List.any_filter]

/-! ## The served-main question: asked per external, refused two ways -/

-- cite: attestation/policy/external_subject_from.go:460-488 sha256:f297c97045d0c8c83a53a6175ee50c622055fe5d59af099717de953ab374ee63
/-- **Hook failed.** The verifier could not answer for the main an external
reads at its path: a refusal, but only when that external asks it, for a
collection with a build left to ask about. -/
theorem served_error_refuses :
    verify true true (some 0) (idx [goodBuild]) [⟨true, some trusted, 0, [0]⟩] = .refused ∧
    -- with no build left to ask about, the scan is rejected, not refused
    verify true true (some 0) (idx [{ goodBuild with signerAllowed := false }]) [⟨true, some trusted, 0, [0]⟩] =
      .result false ∧
    -- an external that declares no servedMain never asks, so cannot be refused by it
    verify true true none (idx [goodBuild]) [⟨true, some trusted, 0, [0]⟩] = .result true ∧
    -- the answer errs only for the main at another path: this external is not refused
    verify true true (some 0) (idx [goodBuild]) [⟨true, some trusted, 0, [1]⟩] = .result true := by
  decide

/-- **Per external, not per scan.** Two externals on one step read the scan's
main at two paths. The answer errs for the main at path 1 only: the external
that reads path 1 refuses, whichever comes first; with only the external that
reads path 0, or one that reads none, the scan is decided. -/
theorem served_asked_per_external :
    verifyAll true true [⟨idx [goodBuild], some 0⟩, ⟨idx [goodBuild], some 1⟩] [⟨true, some trusted, 0, [1]⟩] = .refused ∧
    verifyAll true true [⟨idx [goodBuild], some 1⟩, ⟨idx [goodBuild], some 0⟩] [⟨true, some trusted, 0, [1]⟩] = .refused ∧
    verifyAll true true [⟨idx [goodBuild], some 0⟩, plain (idx [goodBuild])] [⟨true, some trusted, 0, [1]⟩] = .result true := by
  decide

/-- **No hook is not a failed hook.** Without a served-main hook, a step one
of whose externals declares servedMain is refused even with no collection to
ask about, where a hook that errs refuses nothing that was never asked; a step
whose externals declare none is decided without it. -/
theorem no_hook_versus_failed_hook :
    verifyAll true false [⟨idx [goodBuild], some 0⟩, plain (idx [goodBuild])] [] = .refused ∧
    verifyAll true true [⟨idx [goodBuild], some 0⟩, plain (idx [goodBuild])] [] = .result false ∧
    verifyAll true false [plain (idx [goodBuild])] [⟨true, some trusted, 0, []⟩] = .result true := by
  decide

/-! ## What a served answer must mean: current, not merely on main

The engine hands the verifier the main a scan recorded and lets the rego read
the answer; what the answer means is the verifier's. "On main" is not enough.
Main is linear (squash merges), its commits numbered `0..tip`. The verified
commit C contains main up to `b`, the commit the verifier admits it onto (the
merge-base of C and the target, X), and no later main commit. A scan against
main commit `s` diffs against merge-base(C, s), which on a line is `min b s`.

A fix main made at `f ≤ b`, reverted by C, shows in that diff only when the
diff base already has it: `f ≤ min b s`. Against an older main (`s < f`) the
revert diffs clean, and a scan that ran against it never sees the module.
A sound answer is `current` with a target `t ≥ b`: on main and containing
`t`. Pushgate's (`mainHistory.ServedMain`, judge-api) takes `t` = main's tip,
the only target it reads itself, and `tip_target_never_wider` shows that is
never wider than the admission base. -/

/-- The diff base of a scan against main commit `s`, for a commit admitted onto `b`. -/
def scanBase (b s : Nat) : Nat := min b s

/-- The rule #22425 shipped: the scan's main is on main. -/
def holds (tip s : Nat) : Bool := decide (s ≤ tip)

/-- The rule now: on main, and containing the target `t`. -/
def current (tip t s : Nat) : Bool := decide (s ≤ tip) && decide (t ≤ s)

/-- The scan sees C's revert of a fix main made at `f`. -/
def seesRevert (b s f : Nat) : Bool := decide (f ≤ scanBase b s)

/-- **A current main scans exactly the push.** With a target at or after the
admission base, the scan's diff base is the admission base. -/
theorem current_scans_the_push {tip b t s : Nat} (hb : b ≤ t) (h : current tip t s = true) :
    scanBase b s = b := by
  simp only [current, Bool.and_eq_true, decide_eq_true_eq] at h
  simp only [scanBase]
  omega

/-- So it sees every revert of a fix the push's base contains. -/
theorem current_sees_reverts {tip b t s f : Nat} (hb : b ≤ t) (hf : f ≤ b) (h : current tip t s = true) :
    seesRevert b s f = true := by
  simp only [seesRevert, current_scans_the_push hb h, decide_eq_true_eq]
  exact hf

/-- **The gap, closed.** A main older than the admission base is never current. -/
theorem older_main_not_current {tip b t s : Nat} (hb : b ≤ t) (hs : s < b) :
    current tip t s = false := by
  simp only [current, Bool.and_eq_false_iff, decide_eq_false_iff_not]
  omega

/-- **The gap, as shipped.** Main 0..5, a fix at 2, C admitted onto 3 reverts
it, the scan ran against 1: on main, so "holds" admits it, and the revert
diffs clean; "current" refuses it. -/
theorem holds_admits_older_main :
    holds 5 1 = true ∧ seesRevert 3 1 2 = false ∧ current 5 3 1 = false := by
  decide

/-- Main's tip as the target is never wider than the admission base. -/
theorem tip_target_never_wider {tip b s : Nat} (hb : b ≤ tip) (h : current tip tip s = true) :
    current tip b s = true := by
  simp only [current, Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  omega

end CilockEvaluators.SubjectFrom
