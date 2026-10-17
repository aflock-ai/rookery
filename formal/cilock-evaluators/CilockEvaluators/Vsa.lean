-- cite: plugins/attestors/policyverify/policyverify.go:233-503 sha256:6682f70e0eaa39d578e66230186227c6865b2183a0b83b6b48040a7d6211f9b6
-- cite: attestation/workflow/verify.go:333-374 sha256:1b564f1b0bc171a10413ba640db8972cb1c30cb8b2bde719e8d6fb12cb2418ce
-- cite: plugins/attestors/vsa/vsa.go:38 sha256:ea4b5f26d671802f212f2452002bcb25afa9797036154c0f16af56a2abc26f6f
-- cite: plugins/attestors/vsa/vsa.go:121-133 sha256:a2eb3e2dba50cd06617a6a7dfeba23ae9cd575f715bb008749c71eb5ae7f92dc
/-
  CilockEvaluators.Vsa: Verification Summary Attestations.

  Emission: `policyverify.Attest` + `verificationSummaryFromResults`
  (plugins/attestors/policyverify/policyverify.go), surfaced by
  `workflow.Verify` (attestation/workflow/verify.go).

  Consumption: a downstream policy reads a VSA as an external attestation
  (predicate https://slsa.dev/verification_summary/v1, decoded by the
  policyverify factory, which owns the type; plugins/attestors/vsa/vsa.go is
  the same shape registered by name only). The typed factory decodes the
  predicate and checks nothing. Acceptance is the external-envelope gate of
  Gate.lean: signature, subject binding, functionary, the consumer's own Rego
  and AI policies. What a consumer learns about the upstream policy, result
  and time therefore depends on what its Rego checks. `ExactPolicyRego` below
  names that obligation.
-/
import CilockEvaluators.Gate

namespace CilockEvaluators.Vsa

open CilockEvaluators

inductive Result where
  | passed
  | failed
  deriving DecidableEq, Repr

-- cite: plugins/attestors/vsa/vsa.go:71-86 sha256:8f58e9f53744613ec81e012aedc704faf607f0dc0b76dd1ec9b19b16dca5cac2
-- cite: plugins/attestors/policyverify/policyverify.go:198-229 sha256:6454cfeb699a2220bfc81d2d8ba9f4d611e205dc80cc34a2ef518ab540aac117
/-- The predicate (attestation/slsa/verificationsummary.go; vsa.go) plus the
statement subjects (policyverify.go). The stepResults extension a VSA may
carry is read in Verdict.lean (`SummaryView`); a VSA without it is this.
`Digest` here is the plain hash (sha256 under the default context): the
policy subject carries only plain-hash entries, never gitoid or dirhash ones
(#13573), while the predicate's policy digest keeps the full set. -/
structure Vsa where
  subjects : List Subject
  policyUri : String
  policyDigest : PolicyDigest
  verifierId : String
  timeVerified : Timestamp
  inputs : List Digest
  result : Result
  deriving DecidableEq, Repr

/-- One upstream `cilock verify` as `policyverify.Attest` sees it. -/
structure Run where
  /-- The exact decoded DSSE payload bytes of the policy. -/
  policyPayload : String
  policyUri : String
  -- cite: plugins/attestors/policyverify/policyverify.go:234-236 sha256:c230b8950d74bf5783bd434f704317ee37284315367b906a68407c99177c937a
  /-- `policysig.VerifyPolicySignature` (policyverify.go). -/
  policySigOk : Bool
  -- cite: plugins/attestors/policyverify/policyverify.go:242-246 sha256:a524815bd4f3ac2bc1929a3fee8fe8d5d1c2e45b12153d6b18fa6c4cd6e0b0ce
  /-- `policy.DecodePolicyEnvelope` (policyverify.go). -/
  decodeOk : Bool
  seeds : List Subject
  outcome : Gate.VerifyOutcome
  now : Timestamp
  passedInputs : List Digest
  rejectedInputs : List Digest
  /-- The payload digests of the external envelopes that passed, and that were
  rejected (externalInputAttestations, policyverify.go). -/
  passedExternals : List Digest := []
  rejectedExternals : List Digest := []
  /-- `Verify`'s error is a required external that is missing or whose every
  candidate was rejected (`isExternalVerdict`, policyverify.go, #8121): a
  verdict the engine returns as an error only because it stops before the
  steps. Read only when `outcome = .failed false`. -/
  externalUnmet : Bool := false
  deriving DecidableEq, Repr

/-- The verdict a run reached. A completed `accepted b` is `b`; an unmet
required external is FAILED, as a required step with no passing collection
is; a refusal (`.failed true`) or any other error reached none. -/
def verdict (r : Run) : Option Bool :=
  match r.outcome with
  | .accepted b => some b
  | .failed false => if r.externalUnmet then some false else none
  | .failed true => none

theorem verdict_true_iff (r : Run) : verdict r = some true ↔ r.outcome = .accepted true := by
  unfold verdict
  cases h : r.outcome with
  | accepted b => cases b <;> simp
  | failed b => cases b <;> cases r.externalUnmet <;> simp

-- cite: plugins/attestors/policyverify/policyverify.go:234-246 sha256:abcc70a2863fac22524181ed79e94f76e7fff149c29fa316b2b55108f2911946
-- cite: plugins/attestors/policyverify/policyverify.go:315-322 sha256:455bff5ba8567f5bc2e9ad9ece62692d00ea6b1192a457e241c451eba41f4b9c
-- cite: plugins/attestors/policyverify/policyverify.go:484-487 sha256:6eb71cb8138ef3a45489c5b202f940a7db63391745ee1f3272531c5fb557a2db
-- cite: plugins/attestors/policyverify/policyverify.go:479 sha256:02839719c4e110bd96207a38909ffa2888e7722a322a8371f623ce1e38378b65
-- cite: plugins/attestors/policyverify/policyverify.go:490-492 sha256:ed4ebc950ea16f6f8afc3e555966e8039c03baf1656fbfcfaf2d5d53af0faf55
-- cite: plugins/attestors/policyverify/policyverify.go:451-477 sha256:92a13498dd9b9d65b66f2f0af09ab4e837a490041d8ac95ef16a3c6fd9328f23
-- cite: plugins/attestors/policyverify/policyverify.go:198-229 sha256:6454cfeb699a2220bfc81d2d8ba9f4d611e205dc80cc34a2ef518ab540aac117
/-- `Attest` + `verificationSummaryFromResults`. `hash` is the digest function
over exact bytes.
* policy signature or decode failure: no VSA (policyverify.go);
* `Verify` returned a refusal, or any error other than an unmet required
  external: no VSA (policyverify.go);
* an unmet required external: a FAILED VSA (policyverify.go, #8121);
* otherwise a VSA whose result is PASSED iff accepted (policyverify.go),
  whose policy digest is the digest of the exact payload (policyverify.go),
  whose verifier id is the constant "aflock" (policyverify.go),
  whose inputs are the passed collections plus, on failure, the rejected ones
  (policyverify.go), then the passed externals plus, on failure, the
  rejected ones (externalInputAttestations), and whose subjects are the seeds plus the policy
  subject (policyverify.go). -/
def emit (hash : String → Digest) (r : Run) : Option Vsa :=
  if !r.policySigOk || !r.decodeOk then none
  else match verdict r with
    | none => none
    | some b => some
      { subjects := r.seeds ++ [⟨hash r.policyPayload⟩]
        policyUri := r.policyUri
        policyDigest := hash r.policyPayload
        verifierId := "aflock"
        timeVerified := r.now
        inputs := r.passedInputs ++ (if b then [] else r.rejectedInputs) ++
          r.passedExternals ++ (if b then [] else r.rejectedExternals)
        result := if b then .passed else .failed }

theorem emit_refusal_none (hash : String → Digest) (r : Run)
    (h : r.outcome = .failed true) : emit hash r = none := by
  have hv : verdict r = none := by unfold verdict; rw [h]
  unfold emit; split
  · rfl
  · rw [hv]

/-- Any other error, unless it is an unmet required external, emits nothing. -/
theorem emit_error_none (hash : String → Digest) (r : Run)
    (h : r.outcome = .failed false) (hu : r.externalUnmet = false) : emit hash r = none := by
  have hv : verdict r = none := by unfold verdict; rw [h]; simp [hu]
  unfold emit; split
  · rfl
  · rw [hv]

/-- #8121: an unmet required external under a verified policy emits a FAILED
VSA. Before, it emitted nothing and the verdict left no evidence. -/
theorem emit_external_unmet_failed (hash : String → Digest) (r : Run)
    (hs : r.policySigOk = true) (hd : r.decodeOk = true)
    (h : r.outcome = .failed false) (hu : r.externalUnmet = true) :
    ∃ v, emit hash r = some v ∧ v.result = .failed := by
  have hv : verdict r = some false := by unfold verdict; rw [h]; simp [hu]
  unfold emit
  simp only [hs, hd, Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte, hv]
  exact ⟨_, rfl, rfl⟩

/-- What an emitted VSA says about its run. -/
theorem emit_sound (hash : String → Digest) (r : Run) (v : Vsa) (h : emit hash r = some v) :
    r.policySigOk = true ∧ r.decodeOk = true ∧ v.policyDigest = hash r.policyPayload ∧
      v.timeVerified = r.now ∧ v.verifierId = "aflock" ∧
      (∀ s ∈ r.seeds, s ∈ v.subjects) ∧
      (v.result = .passed ↔ r.outcome = .accepted true) ∧
      (v.result = .failed ↔ verdict r = some false) := by
  unfold emit at h
  split at h
  · simp at h
  · rename_i hok
    simp only [Bool.or_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true, not_or] at hok
    obtain ⟨hs, hd⟩ := hok
    have hs' : r.policySigOk = true := by simpa using hs
    have hd' : r.decodeOk = true := by simpa using hd
    split at h
    · simp at h
    · rename_i b hout
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨hs', hd', rfl, rfl, rfl, fun s hs => by simp [hs], ?_, ?_⟩
      · rw [← verdict_true_iff, hout]; cases b <;> simp
      · rw [hout]; cases b <;> simp

-- cite: plugins/attestors/policyverify/policyverify.go:407-447 sha256:01607f0dd65467b21b554d11386ce9b873ba22c7da4af0eb899d1cf30fef7581
/-- A VSA names the external evidence that decided it: every passed external
envelope by its payload digest, and on a FAILED verdict every rejected one.
A PASSED VSA names no rejected external, as for collections. -/
theorem emit_names_externals (hash : String → Digest) (r : Run) (v : Vsa) (h : emit hash r = some v) :
    (∀ d ∈ r.passedExternals, d ∈ v.inputs) ∧
      (v.result = .failed → ∀ d ∈ r.rejectedExternals, d ∈ v.inputs) ∧
      (v.result = .passed → v.inputs = r.passedInputs ++ r.passedExternals) := by
  unfold emit at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i b _
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨fun d hd => by simp [hd], fun hf d hd => ?_, fun hp => ?_⟩
      · cases b <;> simp_all
      · cases b <;> simp_all

/-! ## Consumption -/

-- cite: attestation/policy/policy.go:1830 sha256:a66860576a2118541df86481df475f9f83f3a31cc93666bfcc6fd6cba3e4cc33
/-- A candidate VSA envelope in a downstream verify. `sigOk`: its DSSE
signature verified against the downstream policy's roots/keys, naming
`signer` (source/verified.go; policy.go). -/
structure Candidate where
  vsa : Vsa
  signer : VerifierIdentity
  sigOk : Bool
  deriving DecidableEq, Repr

-- cite: attestation/policy/policy.go:1830-1841 sha256:f100b55459c88dd720341e0520bbfce7ea9953388dbc3c2b1340ff49ff4c60f0
/-- The consumer's view of a candidate as a `Gate.Envelope`: signature errors
and subject-unbound both surface as envelope errors (policy.go);
no commit binding and no declared `commitSubject`, so `commitUnbound` is
false; the consumer's Rego over the predicate; its AI policies (none, for the
VSA gates modelled here). -/
def toEnvelope (allowed : VerifierIdentity → Bool) (requested : Subject) (consumer : Vsa → Verdict)
    (c : Candidate) : Gate.Envelope :=
  { sigErrors := !(c.sigOk && c.vsa.subjects.contains requested)
    subjectUnbound := !c.vsa.subjects.contains requested
    commitUnbound := false
    signerAllowed := allowed c.signer
    hasAttestor := true
    regoV := consumer c.vsa
    aiV := .pass }

/-- The downstream external gate accepts this VSA. -/
def accepts (allowed : VerifierIdentity → Bool) (requested : Subject) (consumer : Vsa → Verdict)
    (c : Candidate) : Prop :=
  Gate.envGate (toEnvelope allowed requested consumer c) = .passed

/-- The engine's own guarantees, whatever the consumer's Rego: a verified
signature, the requested subject among the signed subjects, an allowed
signer, and a passing consumer Rego. Nothing about the VSA's result, policy
digest or time is checked by the engine itself. -/
theorem accepts_iff (allowed : VerifierIdentity → Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) :
    accepts allowed requested consumer c ↔
      c.sigOk = true ∧ requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧
        consumer c.vsa = .pass := by
  unfold accepts
  rw [Gate.envGate_passed_iff]
  simp only [toEnvelope, Bool.not_eq_false', Bool.and_eq_true, List.contains_iff_mem, and_true,
    true_and]
  constructor
  · intro ⟨⟨h1, h2⟩, h3, h4⟩; exact ⟨h1, h2, h3, h4⟩
  · intro ⟨h1, h2, h3, h4⟩; exact ⟨⟨h1, h2⟩, h3, h4⟩

/-- Which identity produced which VSA body. Abstract: a relation on the world. -/
structure World where
  produced : VerifierIdentity → Vsa → Prop

/-- The trust assumptions, named and separate from every definition.

* `unforgeable`: a verified DSSE signature (Fulcio chain + TSA, or a pinned
  key) means `signer` produced exactly these bytes.
* `honestVerifier`: an identity the consumer allows signs only VSAs that
  `emit` produced from a real run of this verifier. This is where a consumer
  trusts the upstream verifier binary; nothing checks it cryptographically.
* `digestInjective`: collision resistance of the digest over exact bytes.

AI provider honesty is NOT assumed anywhere: the AI side is modelled as
fail-closed on every answer shape (Ai.lean), and `Ai.Contract`, once a
premise about the in-process provider code, is now enforced by
`EvaluateAIPolicyWithProvider` for any provider (`Ai.checked_contract`). -/
structure Assumptions (hash : String → Digest) (W : World) (allowed : VerifierIdentity → Bool) : Prop where
  unforgeable : ∀ c : Candidate, c.sigOk = true → W.produced c.signer c.vsa
  honestVerifier : ∀ id v, allowed id = true → W.produced id v → ∃ r, emit hash r = some v
  digestInjective : ∀ p q, hash p = hash q → p = q

/-- The consumer's Rego admits a VSA only when it reports PASSED, names
exactly the expected policy digest, and was produced inside the freshness
window ending at the consumer's `now`. -/
def ExactPolicyRego (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp) : Prop :=
  ∀ v, consumer v = .pass →
    v.result = .passed ∧ v.policyDigest = expected ∧ v.timeVerified ≤ now ∧ now ≤ v.timeVerified + window

/-- **vsa_exact_policy_sound.** Under the assumptions, and for a consumer whose
Rego checks exact policy, result and freshness, an accepted VSA is about the
requested subject, was signed by an allowed verifier, reports PASSED, names
the byte-identical expected policy digest, and is fresh. -/
theorem vsa_exact_policy_sound (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hrego : ExactPolicyRego consumer expected now window)
    (requested : Subject) (c : Candidate) (h : accepts allowed requested consumer c) :
    requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧ W.produced c.signer c.vsa ∧
      c.vsa.result = .passed ∧ c.vsa.policyDigest = expected ∧
      c.vsa.timeVerified ≤ now ∧ now ≤ c.vsa.timeVerified + window := by
  obtain ⟨hsig, hsub, hal, hcons⟩ := (accepts_iff allowed requested consumer c).1 h
  obtain ⟨hres, hdig, ht1, ht2⟩ := hrego c.vsa hcons
  exact ⟨hsub, hal, A.unforgeable c hsig, hres, hdig, ht1, ht2⟩

/-- **E7, non-amplification.** Under the same premises an accepted VSA stands
for a real upstream run that ACCEPTED, under a policy whose exact payload has
the expected digest (so, by collision resistance, the byte-identical policy),
about the requested subject (as a seed, or as the policy subject itself). No
FAILED verdict and no other policy's verdict can stand in for it. -/
theorem vsa_non_amplification (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hrego : ExactPolicyRego consumer expected now window)
    (requested : Subject) (c : Candidate) (h : accepts allowed requested consumer c) :
    ∃ r : Run, emit hash r = some c.vsa ∧ r.outcome = .accepted true ∧ r.policySigOk = true ∧
      hash r.policyPayload = expected ∧
      (∀ p, hash p = expected → p = r.policyPayload) ∧
      (requested ∈ r.seeds ∨ requested = ⟨hash r.policyPayload⟩) := by
  obtain ⟨hsub, hal, hprod, hres, hdig, _, _⟩ :=
    vsa_exact_policy_sound hash W allowed A consumer expected now window hrego requested c h
  obtain ⟨r, hr⟩ := A.honestVerifier c.signer c.vsa hal hprod
  obtain ⟨hsig, _, hpd, _, _, _, hpass, _⟩ := emit_sound hash r c.vsa hr
  have hpayload : hash r.policyPayload = expected := by rw [← hpd, hdig]
  refine ⟨r, hr, hpass.1 hres, hsig, hpayload, fun p hp => A.digestInjective p _ (hp.trans hpayload.symm), ?_⟩
  -- the subjects of an emitted VSA are the seeds plus the policy subject
  unfold emit at hr
  split at hr
  · simp at hr
  · split at hr
    · simp at hr
    · simp only [Option.some.injEq] at hr
      rw [← hr] at hsub
      simp only [List.mem_append, List.mem_singleton] at hsub
      exact hsub

-- cite: plugins/attestors/policyverify/policyverify.go:213-215 sha256:672211eddcc08ff32c400251d051e025b4f9e2ff9b792f734e5e2c7db682ec8a
/-- The policy subject: every VSA of a policy names that policy's digest as a
subject (policyverify.go), so a verify seeded with a POLICY digest binds
to every VSA of that policy, whatever artifact it was about. The subject
holds the plain-hash entries only (#13573); a context that computed no plain
hash emits none, which the default context never is (it computes sha256). -/
theorem policy_subject_matches_every_artifact (hash : String → Digest) (r₁ r₂ : Run) (v₁ v₂ : Vsa)
    (h₁ : emit hash r₁ = some v₁) (h₂ : emit hash r₂ = some v₂)
    (hp : r₁.policyPayload = r₂.policyPayload) :
    (⟨hash r₁.policyPayload⟩ : Subject) ∈ v₁.subjects ∧ (⟨hash r₁.policyPayload⟩ : Subject) ∈ v₂.subjects := by
  constructor
  · unfold emit at h₁; split at h₁
    · simp at h₁
    · split at h₁
      · simp at h₁
      · simp only [Option.some.injEq] at h₁; rw [← h₁]; simp
  · unfold emit at h₂; split at h₂
    · simp at h₂
    · split at h₂
      · simp at h₂
      · simp only [Option.some.injEq] at h₂; rw [← h₂, hp]; simp

end CilockEvaluators.Vsa
