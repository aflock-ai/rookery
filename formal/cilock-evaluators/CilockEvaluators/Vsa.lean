-- cite: plugins/attestors/policyverify/policyverify.go:488-791 sha256:c4efa792c6bd8692e1fedacb297e5766297fabf7761a5de2374510a87577f121
-- cite: attestation/workflow/verify.go:445-498 sha256:ffc875da74be4a5060d7f590e2f0859180088c1972f47ddeb592c5bcb4b7de3a
-- cite: plugins/attestors/vsa/vsa.go:38 sha256:ea4b5f26d671802f212f2452002bcb25afa9797036154c0f16af56a2abc26f6f
-- cite: plugins/attestors/vsa/vsa.go:121-133 sha256:a2eb3e2dba50cd06617a6a7dfeba23ae9cd575f715bb008749c71eb5ae7f92dc
-- cite: attestation/policy/vsa_verdict.go:45-63 sha256:2992443a6b5141bc790b0a80df21c270c761fff1655e67c05d8caf724560d1f7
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
  Gate.lean: signature, subject binding, functionary, the engine's verdict
  check (`checkVerdict`, vsa_verdict.go), the consumer's own Rego and AI
  policies.

  The verdict check refuses a verification summary whose signed
  `verificationResult` is not PASSED before any Rego runs, unless the external
  sets `admitFailedVerdicts`. So on the default path (`admitFailed = false`)
  the engine alone guarantees the admitted VSA reports PASSED, whatever the
  consumer's Rego says (`accepts_default_passed`). On the opt-in path the
  result, like the policy digest and the age on either path, depends on what
  the consumer's Rego checks. `ExactPolicyRego` and `PolicyFreshRego` below
  name those obligations.
-/
import CilockEvaluators.Gate

namespace CilockEvaluators.Vsa

open CilockEvaluators

inductive Result where
  | passed
  | failed
  deriving DecidableEq, Repr

-- cite: plugins/attestors/vsa/vsa.go:71-86 sha256:8f58e9f53744613ec81e012aedc704faf607f0dc0b76dd1ec9b19b16dca5cac2
-- cite: plugins/attestors/policyverify/policyverify.go:345-376 sha256:6454cfeb699a2220bfc81d2d8ba9f4d611e205dc80cc34a2ef518ab540aac117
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
  -- cite: plugins/attestors/policyverify/policyverify.go:489-491 sha256:7f6eec086b92bb8898cb13da593af23b1c3f693836c93871e92a11ed3a1900ae
  /-- `policysig.VerifyPolicySignature` (policyverify.go), with the policy's
  signer decided by an algorithm cutoff when one is set (#25825). -/
  policySigOk : Bool
  -- cite: plugins/attestors/policyverify/policyverify.go:416-420 sha256:a524815bd4f3ac2bc1929a3fee8fe8d5d1c2e45b12153d6b18fa6c4cd6e0b0ce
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

-- cite: plugins/attestors/policyverify/policyverify.go:489-501 sha256:22276300998bd8340d49c3a7fca1c0f01c57018c5004a9ff2f465f169539fc71
-- cite: plugins/attestors/policyverify/policyverify.go:494-501 sha256:455bff5ba8567f5bc2e9ad9ece62692d00ea6b1192a457e241c451eba41f4b9c
-- cite: plugins/attestors/policyverify/policyverify.go:701-704 sha256:6eb71cb8138ef3a45489c5b202f940a7db63391745ee1f3272531c5fb557a2db
-- cite: plugins/attestors/policyverify/policyverify.go:696 sha256:02839719c4e110bd96207a38909ffa2888e7722a322a8371f623ce1e38378b65
-- cite: plugins/attestors/policyverify/policyverify.go:707-709 sha256:ed4ebc950ea16f6f8afc3e555966e8039c03baf1656fbfcfaf2d5d53af0faf55
-- cite: plugins/attestors/policyverify/policyverify.go:668-694 sha256:92a13498dd9b9d65b66f2f0af09ab4e837a490041d8ac95ef16a3c6fd9328f23
-- cite: plugins/attestors/policyverify/policyverify.go:345-376 sha256:6454cfeb699a2220bfc81d2d8ba9f4d611e205dc80cc34a2ef518ab540aac117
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

-- cite: plugins/attestors/policyverify/policyverify.go:624-664 sha256:01607f0dd65467b21b554d11386ce9b873ba22c7da4af0eb899d1cf30fef7581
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

-- cite: attestation/policy/external_peers.go:52 sha256:a62b207c893e4ebfa437a3119462372ed1963fa45ab2ec9cdc0600e16c16e6cd
/-- A candidate VSA envelope in a downstream verify. `sigOk`: its DSSE
signature verified against the downstream policy's roots/keys, naming
`signer` (source/verified.go; policy.go). -/
structure Candidate where
  vsa : Vsa
  signer : VerifierIdentity
  sigOk : Bool
  deriving DecidableEq, Repr

-- cite: attestation/policy/external_peers.go:58-65 sha256:73c048fdaa65a3118554356aa87f8effdf016402e34b396804b78d424cd4b7cc
-- cite: attestation/policy/step.go:201-206 sha256:e5068a82df70415b14e303359949503199d0613bfe205f26dfcbd0ec092fd22c
-- cite: attestation/policy/policy.go:2171-2175 sha256:683b96a76e3078b9a03bf251d60dbac806baa77d690691a83d238be6d0fd3bf3
-- cite: attestation/policy/vsa_verdict.go:27-35 sha256:80099323d9cfd1c48eb64b359fd806844f2e68cf3aff90b36229592b1b0d63e2
-- cite: attestation/policy/vsa_verdict.go:45-63 sha256:2992443a6b5141bc790b0a80df21c270c761fff1655e67c05d8caf724560d1f7
/-- The consumer's view of a candidate as a `Gate.Envelope`: signature errors
and subject-unbound both surface as envelope errors (policy.go);
no commit binding and no declared `commitSubject`, so `commitUnbound` is
false; the consumer's Rego over the predicate; its AI policies (none, for the
VSA gates modelled here).

`admitFailed` is the external's `admitFailedVerdicts` (step.go). Unless it is
set, `checkVerdict` (vsa_verdict.go) refuses a candidate whose signed
`verificationResult` is not exactly `PASSED`, before Rego and AI run. The
model's `Result` has two values: `failed` stands for every non-PASSED reading
(FAILED, absent, lower-case, a payload that does not decode), which the engine
refuses alike. -/
def toEnvelope (allowed : VerifierIdentity → Bool) (admitFailed : Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) : Gate.Envelope :=
  { sigErrors := !(c.sigOk && c.vsa.subjects.contains requested)
    subjectUnbound := !c.vsa.subjects.contains requested
    commitUnbound := false
    signerAllowed := allowed c.signer
    hasAttestor := true
    verdictRefused := !admitFailed && c.vsa.result != Result.passed
    regoV := consumer c.vsa
    aiV := .pass }

/-- The downstream external gate accepts this VSA. -/
def accepts (allowed : VerifierIdentity → Bool) (admitFailed : Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) : Prop :=
  Gate.envGate (toEnvelope allowed admitFailed requested consumer c) = .passed

/-- The engine's own guarantees, whatever the consumer's Rego: a verified
signature, the requested subject among the signed subjects, an allowed
signer, a PASSED result unless the external opted in with `admitFailed`, and
a passing consumer Rego. Nothing about the VSA's policy digest or time is
checked by the engine itself, and on the opt-in path nothing about its
result either. -/
theorem accepts_iff (allowed : VerifierIdentity → Bool) (admitFailed : Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) :
    accepts allowed admitFailed requested consumer c ↔
      c.sigOk = true ∧ requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧
        (admitFailed = false → c.vsa.result = .passed) ∧ consumer c.vsa = .pass := by
  unfold accepts
  rw [Gate.envGate_passed_iff]
  have hv : ((!admitFailed && c.vsa.result != Result.passed) = false) ↔
      (admitFailed = false → c.vsa.result = Result.passed) := by
    cases admitFailed <;> cases c.vsa.result <;> first | decide | simp
  simp only [toEnvelope, Bool.not_eq_false', Bool.and_eq_true, List.contains_iff_mem, and_true,
    true_and, hv]
  constructor
  · intro ⟨⟨h1, h2⟩, h3, h4, h5⟩; exact ⟨h1, h2, h3, h4, h5⟩
  · intro ⟨h1, h2, h3, h4, h5⟩; exact ⟨⟨h1, h2⟩, h3, h4, h5⟩

/-- **The default path (E6).** An external that does not set `admitFailedVerdicts`
accepts only a VSA whose result is PASSED, for ANY consumer Rego, including no
Rego at all. No premise on the consumer, and no `ExactPolicyRego`. -/
theorem accepts_default_passed (allowed : VerifierIdentity → Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate)
    (h : accepts allowed false requested consumer c) : c.vsa.result = .passed :=
  ((accepts_iff allowed false requested consumer c).1 h).2.2.2.1 rfl

/-- The default path, exactly: signature, subject, signer, PASSED, consumer Rego. -/
theorem accepts_default_iff (allowed : VerifierIdentity → Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) :
    accepts allowed false requested consumer c ↔
      c.sigOk = true ∧ requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧
        c.vsa.result = .passed ∧ consumer c.vsa = .pass := by
  rw [accepts_iff]
  constructor
  · intro ⟨h1, h2, h3, h4, h5⟩; exact ⟨h1, h2, h3, h4 rfl, h5⟩
  · intro ⟨h1, h2, h3, h4, h5⟩; exact ⟨h1, h2, h3, fun _ => h4, h5⟩

/-- The opt-in path (`admitFailedVerdicts: true`), exactly: the verdict check is
off, so the result is whatever the consumer's Rego makes of it. This is the
model's former `accepts_iff`. -/
theorem accepts_optin_iff (allowed : VerifierIdentity → Bool) (requested : Subject)
    (consumer : Vsa → Verdict) (c : Candidate) :
    accepts allowed true requested consumer c ↔
      c.sigOk = true ∧ requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧
        consumer c.vsa = .pass := by
  rw [accepts_iff]
  constructor
  · intro ⟨h1, h2, h3, _, h5⟩; exact ⟨h1, h2, h3, h5⟩
  · intro ⟨h1, h2, h3, h5⟩; exact ⟨h1, h2, h3, fun h => absurd h (by decide), h5⟩

/-- Which identity produced which VSA body. Abstract: a relation on the world. -/
structure World where
  produced : VerifierIdentity → Vsa → Prop
  /-- The candidates a verify in this world is actually handed. -/
  presented : Candidate → Prop

/-- The trust assumptions, named and separate from every definition.

* `unforgeable`: for a candidate the verify is handed, a verified DSSE
  signature (Fulcio chain + TSA, or a pinned key) means `signer` produced
  exactly these bytes. It is scoped to `presented` candidates: stated over
  every `Candidate`, it contradicts `honestVerifier` for any allowed signer
  (take a VSA no run emits) and the bundle is unsatisfiable
  (`Witness.unscoped_assumptions_unsatisfiable`).
* `honestVerifier`: an identity the consumer allows signs only VSAs that
  `emit` produced from a real run of this verifier. This is where a consumer
  trusts the upstream verifier binary; nothing checks it cryptographically.
* `digestInjective`: collision resistance of the digest over exact bytes.

AI provider honesty is NOT assumed anywhere: the AI side is modelled as
fail-closed on every answer shape (Ai.lean), and `Ai.Contract`, once a
premise about the in-process provider code, is now enforced by
`EvaluateAIPolicyWithProvider` for any provider (`Ai.checked_contract`). -/
@[hypothesis] structure Assumptions (hash : String → Digest) (W : World) (allowed : VerifierIdentity → Bool) : Prop where
  unforgeable : ∀ c : Candidate, W.presented c → c.sigOk = true → W.produced c.signer c.vsa
  honestVerifier : ∀ id v, allowed id = true → W.produced id v → ∃ r, emit hash r = some v
  digestInjective : ∀ p q, hash p = hash q → p = q

/-- The consumer's Rego admits a VSA only when it reports PASSED, names
exactly the expected policy digest, and was produced inside the freshness
window ending at the consumer's `now`. -/
@[hypothesis] def ExactPolicyRego (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp) : Prop :=
  ∀ v, consumer v = .pass →
    v.result = .passed ∧ v.policyDigest = expected ∧ v.timeVerified ≤ now ∧ now ≤ v.timeVerified + window

/-- What a consumer's Rego must still check, on either path: the policy digest
and the freshness window. (The engine checks neither.) -/
def PolicyFreshRego (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp) : Prop :=
  ∀ v, consumer v = .pass →
    v.policyDigest = expected ∧ v.timeVerified ≤ now ∧ now ≤ v.timeVerified + window

theorem ExactPolicyRego.fresh {consumer : Vsa → Verdict} {expected : PolicyDigest} {now window : Timestamp}
    (h : ExactPolicyRego consumer expected now window) : PolicyFreshRego consumer expected now window :=
  fun v hv => (h v hv).2

/-- The shared core of E6. An accepted candidate is about the requested subject,
signed by an allowed verifier, reports PASSED, names the expected policy digest
and is fresh, given that the consumer's Rego checks digest and freshness and
that the result is guaranteed one of two ways: the external is on the default
path (the engine refuses a non-PASSED verdict), or the consumer's Rego checks
the result itself. -/
theorem vsa_sound_core (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed) (admitFailed : Bool)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hfresh : PolicyFreshRego consumer expected now window)
    (hres : admitFailed = false ∨ ∀ v, consumer v = .pass → v.result = .passed)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed admitFailed requested consumer c) :
    requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧ W.produced c.signer c.vsa ∧
      c.vsa.result = .passed ∧ c.vsa.policyDigest = expected ∧
      c.vsa.timeVerified ≤ now ∧ now ≤ c.vsa.timeVerified + window := by
  obtain ⟨hsig, hsub, hal, himp, hcons⟩ := (accepts_iff allowed admitFailed requested consumer c).1 h
  obtain ⟨hdig, ht1, ht2⟩ := hfresh c.vsa hcons
  have hr : c.vsa.result = .passed := by
    rcases hres with h0 | h1
    · exact himp h0
    · exact h1 c.vsa hcons
  exact ⟨hsub, hal, A.unforgeable c hp hsig, hr, hdig, ht1, ht2⟩

/-- **vsa_exact_policy_sound.** Under the assumptions, and for a consumer whose
Rego checks exact policy, result and freshness, an accepted VSA is about the
requested subject, was signed by an allowed verifier, reports PASSED, names
the byte-identical expected policy digest, and is fresh. Holds on either path:
this is the opt-in theorem (`admitFailed = true` leaves the result to the
Rego). -/
theorem vsa_exact_policy_sound (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed) (admitFailed : Bool)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hrego : ExactPolicyRego consumer expected now window)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed admitFailed requested consumer c) :
    requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧ W.produced c.signer c.vsa ∧
      c.vsa.result = .passed ∧ c.vsa.policyDigest = expected ∧
      c.vsa.timeVerified ≤ now ∧ now ≤ c.vsa.timeVerified + window :=
  vsa_sound_core hash W allowed A admitFailed consumer expected now window hrego.fresh
    (Or.inr fun v hv => (hrego v hv).1) requested c hp h

/-- **vsa_default_policy_sound (E6, default path).** The same conclusion for an
external that does not set `admitFailedVerdicts`, with the consumer's Rego
required to check only digest and freshness. Its result clause is not
assumed: the engine's verdict check supplies it, so a consumer with no
result check, or no Rego beyond digest and freshness, still yields PASSED. -/
theorem vsa_default_policy_sound (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hfresh : PolicyFreshRego consumer expected now window)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed false requested consumer c) :
    requested ∈ c.vsa.subjects ∧ allowed c.signer = true ∧ W.produced c.signer c.vsa ∧
      c.vsa.result = .passed ∧ c.vsa.policyDigest = expected ∧
      c.vsa.timeVerified ≤ now ∧ now ≤ c.vsa.timeVerified + window :=
  vsa_sound_core hash W allowed A false consumer expected now window hfresh (Or.inl rfl)
    requested c hp h

/-- The core of E7: an accepted VSA stands for a real upstream run that
ACCEPTED, under a policy whose exact payload has the expected digest, about the
requested subject (as a seed, or as the policy subject itself). -/
theorem vsa_non_amplification_core (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed) (admitFailed : Bool)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hfresh : PolicyFreshRego consumer expected now window)
    (hres : admitFailed = false ∨ ∀ v, consumer v = .pass → v.result = .passed)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed admitFailed requested consumer c) :
    ∃ r : Run, emit hash r = some c.vsa ∧ r.outcome = .accepted true ∧ r.policySigOk = true ∧
      hash r.policyPayload = expected ∧
      (∀ p, hash p = expected → p = r.policyPayload) ∧
      (requested ∈ r.seeds ∨ requested = ⟨hash r.policyPayload⟩) := by
  obtain ⟨hsub, hal, hprod, hr0, hdig, _, _⟩ :=
    vsa_sound_core hash W allowed A admitFailed consumer expected now window hfresh hres requested c hp h
  obtain ⟨r, hr⟩ := A.honestVerifier c.signer c.vsa hal hprod
  obtain ⟨hsig, _, hpd, _, _, _, hpass, _⟩ := emit_sound hash r c.vsa hr
  have hpayload : hash r.policyPayload = expected := by rw [← hpd, hdig]
  refine ⟨r, hr, hpass.1 hr0, hsig, hpayload, fun p hp => A.digestInjective p _ (hp.trans hpayload.symm), ?_⟩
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

/-- **E7, non-amplification.** Under the same premises as `vsa_exact_policy_sound`
an accepted VSA stands for a real upstream run that ACCEPTED, under a policy
whose exact payload has the expected digest (so, by collision resistance, the
byte-identical policy), about the requested subject. No FAILED verdict and no
other policy's verdict can stand in for it. -/
theorem vsa_non_amplification (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed) (admitFailed : Bool)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hrego : ExactPolicyRego consumer expected now window)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed admitFailed requested consumer c) :
    ∃ r : Run, emit hash r = some c.vsa ∧ r.outcome = .accepted true ∧ r.policySigOk = true ∧
      hash r.policyPayload = expected ∧
      (∀ p, hash p = expected → p = r.policyPayload) ∧
      (requested ∈ r.seeds ∨ requested = ⟨hash r.policyPayload⟩) :=
  vsa_non_amplification_core hash W allowed A admitFailed consumer expected now window hrego.fresh
    (Or.inr fun v hv => (hrego v hv).1) requested c hp h

/-- **E7, default path.** The same, for an external that does not set
`admitFailedVerdicts`, with no result check in the consumer's Rego: the engine
refuses the FAILED verdict, so only an upstream run that accepted can stand
behind an admitted VSA. -/
theorem vsa_default_non_amplification (hash : String → Digest) (W : World)
    (allowed : VerifierIdentity → Bool) (A : Assumptions hash W allowed)
    (consumer : Vsa → Verdict) (expected : PolicyDigest) (now window : Timestamp)
    (hfresh : PolicyFreshRego consumer expected now window)
    (requested : Subject) (c : Candidate) (hp : W.presented c)
    (h : accepts allowed false requested consumer c) :
    ∃ r : Run, emit hash r = some c.vsa ∧ r.outcome = .accepted true ∧ r.policySigOk = true ∧
      hash r.policyPayload = expected ∧
      (∀ p, hash p = expected → p = r.policyPayload) ∧
      (requested ∈ r.seeds ∨ requested = ⟨hash r.policyPayload⟩) :=
  vsa_non_amplification_core hash W allowed A false consumer expected now window hfresh (Or.inl rfl)
    requested c hp h

-- cite: plugins/attestors/policyverify/policyverify.go:360-362 sha256:672211eddcc08ff32c400251d051e025b4f9e2ff9b792f734e5e2c7db682ec8a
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

/-! ## Witnesses

The premises of E6 and E7 are satisfiable, and each new theorem has a concrete
instance. One upstream run accepted and emitted a PASSED VSA, another run
failed and emitted a FAILED one; both are signed by the one allowed signer
and about the same artifact. -/

namespace Witness

def art : Subject := ⟨⟨"artifact"⟩⟩
def ci : VerifierIdentity := ⟨"ci"⟩
def allowedCi (v : VerifierIdentity) : Bool := v == ci
abbrev witHash : String → Digest := Digest.mk

def passedRun : Run :=
  { policyPayload := "policy", policyUri := "p", policySigOk := true, decodeOk := true,
    seeds := [art], outcome := .accepted true, now := 100, passedInputs := [], rejectedInputs := [] }
def failedRun : Run := { passedRun with outcome := .accepted false }

def passedVsa : Vsa :=
  ⟨[art, ⟨witHash "policy"⟩], "p", witHash "policy", "aflock", 100, [], .passed⟩
def failedVsa : Vsa := { passedVsa with result := .failed }

theorem passedVsa_emitted : emit witHash passedRun = some passedVsa := by decide
theorem failedVsa_emitted : emit witHash failedRun = some failedVsa := by decide

abbrev witWorld : World :=
  { produced := fun id v => id = ci ∧ (v = passedVsa ∨ v = failedVsa)
    presented := fun c => c.sigOk = true ∧ c.signer = ci ∧ (c.vsa = passedVsa ∨ c.vsa = failedVsa) }

/-- The trust assumptions hold in this world: a signed, presented candidate is
one `ci` signed, and `ci` signs only VSAs a real run emitted. -/
theorem witAssumptions : Assumptions witHash witWorld allowedCi where
  unforgeable c hp _ := by
    obtain ⟨_, h2, h3⟩ := hp
    show c.signer = ci ∧ (c.vsa = passedVsa ∨ c.vsa = failedVsa)
    exact ⟨h2, h3⟩
  honestVerifier id v _ hp := by
    obtain ⟨_, h | h⟩ := hp
    · exact ⟨passedRun, by rw [h]; exact passedVsa_emitted⟩
    · exact ⟨failedRun, by rw [h]; exact failedVsa_emitted⟩
  digestInjective p q h := Digest.mk.inj h

def goodCand : Candidate := ⟨passedVsa, ci, true⟩
def failedCand : Candidate := ⟨failedVsa, ci, true⟩

/-- No Rego at all. -/
def noRego : Vsa → Verdict := fun _ => .pass

/-- Digest and freshness, and no result check. -/
def freshOnly (v : Vsa) : Verdict :=
  if v.policyDigest = witHash "policy" ∧ v.timeVerified ≤ 100 ∧ 100 ≤ v.timeVerified + 3600
  then .pass else .deny

/-- Result, digest and freshness: the template's shape. -/
def exactRego (v : Vsa) : Verdict :=
  if v.result = .passed ∧ v.policyDigest = witHash "policy" ∧ v.timeVerified ≤ 100 ∧
      100 ≤ v.timeVerified + 3600
  then .pass else .deny

theorem freshOnly_fresh : PolicyFreshRego freshOnly (witHash "policy") 100 3600 := by
  intro v hv
  unfold freshOnly at hv
  split at hv
  · assumption
  · exact absurd hv (by decide)

theorem exactRego_exact : ExactPolicyRego exactRego (witHash "policy") 100 3600 := by
  intro v hv
  unfold exactRego at hv
  split at hv
  · assumption
  · exact absurd hv (by decide)

/-- Default path, E6 (`accepts_default_passed`): a FAILED VSA is refused with no
Rego at all, and with a Rego that checks only digest and freshness and would
admit it. Before #20633 the engine accepted both. -/
theorem failed_default_refused :
    ¬ accepts allowedCi false art noRego failedCand ∧
      ¬ accepts allowedCi false art freshOnly failedCand := by
  unfold accepts; decide

/-- Opt-in path: the same FAILED VSA reaches the Rego and is admitted by one
that does not check the result, and refused by one that does. -/
theorem failed_optin_follows_rego :
    accepts allowedCi true art noRego failedCand ∧
      accepts allowedCi true art freshOnly failedCand ∧
      ¬ accepts allowedCi true art exactRego failedCand := by
  unfold accepts; decide

/-- The default path still accepts a PASSED VSA. -/
theorem passed_default_accepted :
    accepts allowedCi false art noRego goodCand ∧ accepts allowedCi false art freshOnly goodCand := by
  unfold accepts; decide

theorem passed_optin_accepted : accepts allowedCi true art exactRego goodCand := by
  unfold accepts; decide

/-- `vsa_default_policy_sound` is not vacuous: its premises hold and its
conclusion is the PASSED, fresh, expected-policy VSA. The consumer's Rego has no
result clause. -/
theorem default_sound_inhabited :
    art ∈ goodCand.vsa.subjects ∧ allowedCi goodCand.signer = true ∧
      witWorld.produced goodCand.signer goodCand.vsa ∧
      goodCand.vsa.result = .passed ∧ goodCand.vsa.policyDigest = witHash "policy" ∧
      goodCand.vsa.timeVerified ≤ 100 ∧ 100 ≤ goodCand.vsa.timeVerified + 3600 :=
  vsa_default_policy_sound witHash witWorld allowedCi witAssumptions freshOnly (witHash "policy")
    100 3600 freshOnly_fresh art goodCand ⟨rfl, rfl, Or.inl rfl⟩ passed_default_accepted.2

/-- `vsa_default_non_amplification` is not vacuous. -/
theorem default_non_amplification_inhabited :
    ∃ r : Run, emit witHash r = some goodCand.vsa ∧ r.outcome = .accepted true := by
  obtain ⟨r, h1, h2, _⟩ :=
    vsa_default_non_amplification witHash witWorld allowedCi witAssumptions freshOnly
      (witHash "policy") 100 3600 freshOnly_fresh art goodCand ⟨rfl, rfl, Or.inl rfl⟩
      passed_default_accepted.2
  exact ⟨r, h1, h2⟩

/-- The opt-in theorems (`vsa_exact_policy_sound`, `vsa_non_amplification`) are
not vacuous either. -/
theorem optin_sound_inhabited :
    goodCand.vsa.result = .passed ∧
      ∃ r : Run, emit witHash r = some goodCand.vsa ∧ r.outcome = .accepted true := by
  refine ⟨?_, ?_⟩
  · exact (vsa_exact_policy_sound witHash witWorld allowedCi witAssumptions true exactRego
      (witHash "policy") 100 3600 exactRego_exact art goodCand ⟨rfl, rfl, Or.inl rfl⟩
      passed_optin_accepted).2.2.2.1
  · obtain ⟨r, h1, h2, _⟩ :=
      vsa_non_amplification witHash witWorld allowedCi witAssumptions true exactRego
        (witHash "policy") 100 3600 exactRego_exact art goodCand ⟨rfl, rfl, Or.inl rfl⟩
        passed_optin_accepted
    exact ⟨r, h1, h2⟩

/-- A VSA no run emits: its verifier id is not the constant `aflock`. -/
def bogusVsa : Vsa := ⟨[], "", ⟨""⟩, "not-aflock", 0, [], .passed⟩

/-- Why `unforgeable` is scoped to presented candidates. Stated over every
candidate, it needs `produced` to hold for any signed VSA of an allowed signer,
and `honestVerifier` then needs a run to have emitted a VSA whose verifier id
is not `aflock`. So the unscoped pair is unsatisfiable as soon as one signer is
allowed, and every theorem resting on it would hold vacuously. -/
theorem unscoped_assumptions_unsatisfiable (hash : String → Digest)
    (produced : VerifierIdentity → Vsa → Prop) (allowed : VerifierIdentity → Bool)
    (id : VerifierIdentity) (hid : allowed id = true)
    (unforgeable : ∀ c : Candidate, c.sigOk = true → produced c.signer c.vsa)
    (honest : ∀ id v, allowed id = true → produced id v → ∃ r, emit hash r = some v) : False := by
  obtain ⟨r, hr⟩ := honest id bogusVsa hid (unforgeable ⟨bogusVsa, id, true⟩ rfl)
  obtain ⟨_, _, _, _, hv, _⟩ := emit_sound hash r bogusVsa hr
  exact absurd (show "not-aflock" = "aflock" from hv) (by decide)

/-- `Assumptions` is inhabited, on the world every `*_inhabited` theorem above
uses. -/
@[witness Assumptions] theorem assumptions_inhabited : Assumptions witHash witWorld allowedCi := witAssumptions

/-- `ExactPolicyRego` is inhabited by a consumer that also admits something. -/
@[witness ExactPolicyRego] theorem exactPolicyRego_inhabited : ExactPolicyRego exactRego (witHash "policy") 100 3600 :=
  exactRego_exact

end Witness

end CilockEvaluators.Vsa
