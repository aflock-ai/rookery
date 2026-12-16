-- cite: attestation/policy/step.go:1281-1475 sha256:19a715b8bf2ff26eb9d935abd699180b796d8b560b4f28dc65174af20317fcd3
-- cite: attestation/policy/policy.go:2165-2314 sha256:11f0506c7b516b94b996dbfc0234900042e264fcdcfc6819cde51dde89ae6b0f
-- cite: attestation/policy/policy.go:2191-2232 sha256:48e5293f2cc102e1f9594652dfb2ae9ecdea6e7fdbe38e652c6aebe2cdc85bf9
-- cite: attestation/policy/step.go:701-706 sha256:351b4b76ec382062d9d27820da19248c21615a0b0b689b0a5cca2805348efffc
-- cite: attestation/policy/policy.go:876-1083 sha256:7140b34f863aa9dfd199a475e8beb17a90bcfae063391a736f59f512f840dc84
/-
  CilockEvaluators.Gate: how evaluator verdicts combine.

  * the per-collection step gate `gateOneContext` (step.go);
  * the per-envelope external gate (policy.go) and the external
    result (policy.go, step.go);
  * the verdict aggregation of `VerifyWithExternals` (policy.go).

  Trust and linking (functionaries, signatures, subject search, cross-step
  artifact linking) are NOT modelled here: they belong to the cilock-policy
  model. They enter as inputs: a collection handed to the gate has already
  passed functionary validation, and a step's `analyze`/`hasPassed` bits are
  whatever trust + linking + this gate produced.
-/
import CilockEvaluators.Rego
import CilockEvaluators.Ai
import NonVacuity

namespace CilockEvaluators.Gate

open CilockEvaluators

-- cite: attestation/policy/step.go:1340-1360 sha256:75546667101177b8abc744376d1e2c78e540f461fb5c496cd774f4eece73a3c2
/-- One attestor inside a collection. `type` is its attestation type URI
(the legacy-alias lookup of step.go is abstracted away: `type` is
already the matched URI). -/
structure Attestor where
  ref : Nat
  type : String
  deriving DecidableEq, Repr

-- cite: attestation/policy/step.go:1345-1350 sha256:324819cb96f168941ea7d83daabc3d4763e6ffef6233447119460c4a998a3b43
/-- A functionary-authorised collection as the gate receives it. `errors` is
`collection.Errors` non-empty (step.go). -/
structure Collection where
  name : String
  errors : Bool
  attestors : List Attestor
  deriving DecidableEq, Repr

-- cite: attestation/policy/step.go:367-371 sha256:e5a7ca0bacf2e8bc2d6cdb93e579d2eacd4b25db87bf0283aadde46f3de646ca
/-- One required attestation of a step (`Attestation`, step.go). -/
structure Expected where
  type : String
  rego : List Rego.Module
  ai : List Ai.AiPolicy
  deriving DecidableEq, Repr

structure Step where
  name : String
  expected : List Expected
  deriving DecidableEq, Repr

/-- The two evaluators as functions of (attestor, expectation). In the running
system they are `Rego.eval` and `Ai.gate`; here they are parameters so the
combinator theorems hold for ANY evaluator, and the instantiated theorem
below plugs the real ones in. -/
structure Evaluators where
  rego : Attestor → Expected → Verdict
  ai : Attestor → Expected → Verdict

-- cite: attestation/policy/step.go:1334-1346 sha256:fb1d7babc96bdd8eb8d41aa1558eee6564b39c0c3d85b63d34c019c06998c819
/-- Every attestor of the expected type; ALL of them, not the last one
(step.go, "G (#5747)"). -/
def attestorsOf (c : Collection) (t : String) : List Attestor :=
  c.attestors.filter (fun a => a.type == t)

-- cite: attestation/policy/step.go:1379-1384 sha256:9b1f2e85dbf7fe2e48e789c2ba348a08da8aa9332f67f22d237088b39b0ba82f
/-- Verdicts produced for one attestor. AI runs only when Rego passed: a
deterministic rejection is not disclosed to a provider (step.go). -/
def attestorVerdicts (ev : Evaluators) (a : Attestor) (e : Expected) : List Verdict :=
  match ev.rego a e with
  | .pass => [.pass, ev.ai a e]
  | v => [v]

inductive Outcome where
  | wrongName
  | passed
  /-- `refused`: some reason is an evaluation refusal, AI or Rego
  (`evaluationRefusal`, regorefusal.go). -/
  | rejected (refused : Bool)
  deriving DecidableEq, Repr

/-- Every verdict for this attestor passes. -/
def attPass (ev : Evaluators) (a : Attestor) (e : Expected) : Bool :=
  (attestorVerdicts ev a e).all Verdict.passes

def attestorOk (ev : Evaluators) (c : Collection) (e : Expected) : Bool :=
  !(attestorsOf c e.type).isEmpty && (attestorsOf c e.type).all (fun a => attPass ev a e)

def anyRefused (ev : Evaluators) (c : Collection) (s : Step) : Bool :=
  s.expected.any (fun e => (attestorsOf c e.type).any
    (fun a => (attestorVerdicts ev a e).any (fun v => v == .refused)))

-- cite: attestation/policy/step.go:1281-1475 sha256:19a715b8bf2ff26eb9d935abd699180b796d8b560b4f28dc65174af20317fcd3
-- cite: attestation/policy/regorefusal.go:33-45 sha256:93d80ba472d31d6108b51b5208b745b9172ce7a943358feca21eed76028dd87f
-- cite: attestation/policy/step.go:1300-1303 sha256:2e634f1aa948679a297ead28197c9e38d1f45a71bc5784800b0b355fde847122
-- cite: attestation/policy/step.go:1335-1343 sha256:89df68265d5e72f6745d75a94e8a3cf7832c739989594eb18f5ca7b84f31c08d
-- cite: attestation/policy/step.go:1345-1350 sha256:324819cb96f168941ea7d83daabc3d4763e6ffef6233447119460c4a998a3b43
-- cite: attestation/policy/step.go:1379-1387 sha256:5b1c9fe372bf6b19bdc15ca4eec5bb76c8b202999b85531065ff93a166476120
-- cite: attestation/policy/step.go:1347-1430 sha256:b7776c1e3081b7979704d00a2a4cb2d443a38adbbe31743bd8271ab6207761e0
/-- `gateOneContext` (step.go):
* exact step-name match, else skipped (step.go);
* no required attestations: rejected (F9, step.go);
* collection errors: rejected (step.go);
* a command-run/v0.3 skeleton whose trace companion cannot be loaded or does
  not match: rejected before any attestor is read (step.go), so a rule over the
  process tree never runs against a skeleton; modelled under collection errors;
* a required type with no attestor: rejected (step.go);
* every attestor of every required type must pass Rego and AI (step.go). -/
def gate (ev : Evaluators) (s : Step) (c : Collection) : Outcome :=
  if c.name != s.name then .wrongName
  else if !s.expected.isEmpty && !c.errors && s.expected.all (attestorOk ev c) then .passed
  else .rejected (anyRefused ev c s)

theorem attestorVerdicts_pass (ev : Evaluators) (a : Attestor) (e : Expected) :
    attPass ev a e = true ↔ ev.rego a e = .pass ∧ ev.ai a e = .pass := by
  unfold attPass attestorVerdicts
  cases h : ev.rego a e <;> cases h2 : ev.ai a e <;> simp [Verdict.passes]

/-- E2, exact as-built combinator: a collection passes the step gate iff it is
named for the step, the step requires something, the collection carries no
verification errors, every required type is present, and EVERY attestor of
EVERY required type passes EVERY Rego module and EVERY AI policy. -/
theorem gate_passed_iff (ev : Evaluators) (s : Step) (c : Collection) :
    gate ev s c = .passed ↔
      c.name = s.name ∧ s.expected ≠ [] ∧ c.errors = false ∧
        ∀ e ∈ s.expected, attestorsOf c e.type ≠ [] ∧
          ∀ a ∈ attestorsOf c e.type, ev.rego a e = .pass ∧ ev.ai a e = .pass := by
  unfold gate
  by_cases hn : c.name = s.name
  · simp only [hn, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, true_and]
    by_cases hok : (!s.expected.isEmpty && !c.errors && s.expected.all (attestorOk ev c)) = true
    · simp only [hok, ↓reduceIte, true_iff]
      simp only [Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true, List.isEmpty_eq_false_iff,
        List.all_eq_true] at hok
      obtain ⟨⟨hne, herr⟩, hall⟩ := hok
      refine ⟨hne, herr, fun e he => ?_⟩
      have := hall e he
      simp only [attestorOk, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true,
        List.isEmpty_eq_false_iff, List.all_eq_true, attestorVerdicts_pass] at this
      exact this
    · simp only [hok, Bool.false_eq_true, ↓reduceIte, reduceCtorEq, false_iff]
      intro ⟨hne, herr, hall⟩
      apply hok
      simp only [Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true, List.isEmpty_eq_false_iff,
        List.all_eq_true]
      refine ⟨⟨hne, herr⟩, fun e he => ?_⟩
      simp only [attestorOk, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true,
        List.isEmpty_eq_false_iff, List.all_eq_true, attestorVerdicts_pass]
      exact hall e he
  · have : (c.name != s.name) = true := by simpa using hn
    simp only [this, ↓reduceIte, reduceCtorEq, false_iff]
    intro ⟨h, _⟩
    exact hn h

/-- E1 lifted to the gate: any non-pass verdict from any evaluator on any
attestor of a required type rejects the collection. -/
theorem gate_fail_closed (ev : Evaluators) (s : Step) (c : Collection)
    (e : Expected) (he : e ∈ s.expected) (a : Attestor) (ha : a ∈ attestorsOf c e.type)
    (hbad : ev.rego a e ≠ .pass ∨ ev.ai a e ≠ .pass) : gate ev s c ≠ .passed := by
  intro h
  obtain ⟨_, _, _, hall⟩ := (gate_passed_iff ev s c).1 h
  obtain ⟨hr, hai⟩ := (hall e he).2 a ha
  rcases hbad with hb | hb
  · exact hb hr
  · exact hb hai

-- cite: attestation/policy/step.go:1334-1346 sha256:fb1d7babc96bdd8eb8d41aa1558eee6564b39c0c3d85b63d34c019c06998c819
-- cite: attestation/policy/step.go:1366-1378 sha256:5d51ab426742a8cae5defaad4ebca9691fcde2cf93ca38b9ad39cb667caf95cf
/-- No last-writer-wins: a passing duplicate cannot shadow a failing attestor
of the same type (step.go). -/
theorem no_shadowing (ev : Evaluators) (s : Step) (c : Collection) (e : Expected)
    (he : e ∈ s.expected) (good bad : Attestor)
    (hbad : bad ∈ attestorsOf c e.type) (_hgood : good ∈ attestorsOf c e.type)
    (_hg : ev.rego good e = .pass ∧ ev.ai good e = .pass) (hb : ev.rego bad e ≠ .pass) :
    gate ev s c ≠ .passed :=
  gate_fail_closed ev s c e he bad hbad (Or.inl hb)

-- cite: attestation/policy/policy.go:2099-2373 sha256:4e7716567b547bf50f69206c611098097000cf80b9362b7c54b50469a47e6276
/-! ## External attestations (policy.go)

The stock semantics. An external that sets childPolicyDigest or
timestampConstraint is decided by `Nested.externalLatest` instead
(external_latest.go), which reduces to `external` when neither is set. -/

/-- One candidate envelope for an external, as the external gate sees it. -/
structure Envelope where
  -- cite: attestation/policy/external_peers.go:52 sha256:a62b207c893e4ebfa437a3119462372ed1963fa45ab2ec9cdc0600e16c16e6cd
  /-- The source reported envelope errors and no verifier (`admitCandidate`, external_peers.go). -/
  sigErrors : Bool
  -- cite: attestation/policy/external_peers.go:58-65 sha256:73c048fdaa65a3118554356aa87f8effdf016402e34b396804b78d424cd4b7cc
  /-- Those errors say the signed subjects do not name the requested
  subject (`ErrExternalSubjectNotRequested`, `admitCandidate`, external_peers.go). -/
  subjectUnbound : Bool
  -- cite: attestation/policy/external_peers.go:57-80 sha256:35725beaace49492a5e3b33328fccf63b17b42b317a2644591a8b8da0fedc660
  /-- The envelope is not about this external's commit: some external of its
  predicate type declares a `commitSubject` and the signed payload does not
  match THIS external's declaration (`MatchExternalSubjects`), or a commit
  binding is set and the envelope is not bound to it. Both checks run in
  that order, right after the signature check, and both make the candidate
  unbound (`admitCandidate`, external_peers.go). -/
  commitUnbound : Bool
  -- cite: attestation/policy/external_peers.go:85-95 sha256:8fbdd302e9dab0562389bbb4b3a1ecc432bfdbfac12e1a00ffab9ad9744493f3
  /-- Some verifier matched some functionary, and for a node record type
  (launch-boundary, -privilege, -egress) is an exact node leaf admitted
  through the functionary's roots (`admitCandidate`, external_peers.go; boundary_signer.go). -/
  signerAllowed : Bool
  hasAttestor : Bool
  -- cite: attestation/policy/vsa_verdict.go:45-63 sha256:2992443a6b5141bc790b0a80df21c270c761fff1655e67c05d8caf724560d1f7
  -- cite: attestation/policy/policy.go:2171-2175 sha256:683b96a76e3078b9a03bf251d60dbac806baa77d690691a83d238be6d0fd3bf3
  /-- `checkVerdict` refused the candidate: a SLSA or Pushgate verification
  summary whose signed `predicate.verificationResult` is not exactly `PASSED`,
  on an external that does not set `admitFailedVerdicts` (vsa_verdict.go). The
  check runs after the signer and attestor checks and before Rego and AI, and
  it is a plain rejection, not an evaluation refusal. Any other predicate type
  never sets it. -/
  verdictRefused : Bool
  regoV : Verdict
  aiV : Verdict
  deriving DecidableEq, Repr

inductive EnvOutcome where
  | unbound
  /-- `refused`: the rejection reason is an evaluation refusal, AI or Rego
  (`evaluationRefusal`, regorefusal.go), which `refusedAIResults` reports
  (policy.go). -/
  | rejected (refused : Bool)
  | passed
  deriving DecidableEq, Repr

def envGate (e : Envelope) : EnvOutcome :=
  if e.sigErrors then (if e.subjectUnbound then .unbound else .rejected false)
  else if e.commitUnbound then .unbound
  else if !e.signerAllowed then .rejected false
  else if !e.hasAttestor then .rejected false
  else if e.verdictRefused then .rejected false
  else if e.regoV != .pass then .rejected (e.regoV == .refused)
  else if e.aiV != .pass then .rejected (e.aiV == .refused)
  else .passed

theorem envGate_passed_iff (e : Envelope) :
    envGate e = .passed ↔
      e.sigErrors = false ∧ e.commitUnbound = false ∧ e.signerAllowed = true ∧
        e.hasAttestor = true ∧ e.verdictRefused = false ∧ e.regoV = .pass ∧ e.aiV = .pass := by
  unfold envGate
  cases e.sigErrors <;> cases e.commitUnbound <;> cases e.signerAllowed <;> cases e.hasAttestor <;>
    cases e.verdictRefused <;> simp <;> (try split) <;> simp_all <;> (try split) <;> simp_all

/-- A Rego evaluation of an external that ran out of its deadline is a
refused rejection, not a completed one: the reason is an
`ErrRegoEvaluationRefused`, which `refusedAIResults` reports (policy.go,
regorefusal.go, #9872). -/
theorem env_rego_deadline_refuses (e : Envelope) (hs : e.sigErrors = false)
    (hc : e.commitUnbound = false) (ha : e.signerAllowed = true) (hat : e.hasAttestor = true)
    (hv : e.verdictRefused = false)
    (hr : e.regoV = .refused) : envGate e = .rejected true := by
  simp [envGate, hs, hc, ha, hat, hv, hr]

/-- A refused verdict is a rejection whatever Rego and AI would say: the
check runs before both, so an evaluator that would admit (or that is never
run) cannot rescue the candidate. It is a completed rejection, not an
evaluation refusal. -/
theorem env_verdict_refusal_rejects (e : Envelope) (hs : e.sigErrors = false)
    (hc : e.commitUnbound = false) (ha : e.signerAllowed = true) (hat : e.hasAttestor = true)
    (hv : e.verdictRefused = true) : envGate e = .rejected false := by
  simp [envGate, hs, hc, ha, hat, hv]

-- cite: attestation/policy/policy.go:2186-2232 sha256:1e6932d747251682ee2597d3e8eedbf3681482b57fab66b900550f42af858ab4
-- cite: attestation/policy/step.go:701-706 sha256:351b4b76ec382062d9d27820da19248c21615a0b0b689b0a5cca2805348efffc
/-- What one external yields (policy.go, step.go). -/
inductive ExtOutcome where
  /-- required and nothing bound was found: `ErrMissingExternalAttestation`. -/
  | missing
  /-- required, candidates found, all rejected: `ErrExternalAttestationRejected`. -/
  | allRejected
  /-- optional and nothing bound was found. -/
  | skipped
  /-- a result; `refusedOnly` marks no pass and some evaluation refusal. -/
  | result (passed : Bool) (refusedOnly : Bool)
  deriving DecidableEq, Repr

def isPassed : EnvOutcome → Bool
  | .passed => true
  | _ => false

def isRejected : EnvOutcome → Bool
  | .rejected _ => true
  | _ => false

def isRefusedRej : EnvOutcome → Bool
  | .rejected true => true
  | _ => false

def external (required : Bool) (envs : List Envelope) : ExtOutcome :=
  let outs := envs.map envGate
  let anyPass := outs.any isPassed
  let anyRej := outs.any isRejected
  if !anyPass && !anyRej then (if required then .missing else .skipped)
  else if !anyPass && required then .allRejected
  else .result anyPass (!anyPass && outs.any isRefusedRej)

/-- An external contributes a pass only through an envelope that passed the
envelope gate, that is, one whose signer was allowed and whose Rego and AI
evaluators both passed. -/
theorem external_pass_has_witness (required : Bool) (envs : List Envelope) (r : Bool)
    (h : external required envs = .result true r) :
    ∃ e ∈ envs, envGate e = .passed := by
  unfold external at h
  simp only at h
  split at h
  · split at h <;> simp at h
  · split at h
    · simp at h
    · simp only [ExtOutcome.result.injEq] at h
      obtain ⟨hp, _⟩ := h
      simp only [List.any_eq_true, List.mem_map] at hp
      obtain ⟨o, ⟨e, he, heo⟩, ho⟩ := hp
      refine ⟨e, he, ?_⟩
      rw [heo]
      cases o <;> simp_all [isPassed]

-- cite: attestation/policy/policy.go:876-1083 sha256:7140b34f863aa9dfd199a475e8beb17a90bcfae063391a736f59f512f840dc84
/-! ## Aggregation (`VerifyWithExternals`, policy.go)
A verify with an algorithm cutoff (`WithAlgorithmCutoff`, #25757) has one
more no-verdict exit, `algorithmCutoff.unreadRefusal`, which this model does not
carry: it is the verify without a cutoff. -/

/-- A step's result as the aggregation reads it. `analyze` is
`StepResult.Analyze()`; `hasPassed` is `HasPassed()`; `refusal` says some
rejected collection's reason is an evaluation refusal, an AI refusal or a
Rego deadline (`evaluationRefusal`, regorefusal.go, #9872). These come from
the trust + linking model and from `gate` above. -/
structure StepSummary where
  analyze : Bool
  hasPassed : Bool
  refusal : Bool
  deriving DecidableEq, Repr

/-- The verify outcome.
* `accepted b`: `Verify` returned `(b, _, nil)`, a completed verdict;
* `failed refusal`: `Verify` returned an error (`refusal`: the error is an
  `ErrAIEvaluationRefused` or an `ErrRegoEvaluationRefused`). -/
inductive VerifyOutcome where
  | accepted (pass : Bool)
  | failed (refusal : Bool)
  deriving DecidableEq, Repr

def isExtErr : ExtOutcome → Bool
  | .missing | .allRejected => true
  | _ => false

def extAnalyze : ExtOutcome → Bool
  | .skipped => true
  | .result p _ => p
  | _ => false

def extVerified : ExtOutcome → Bool
  | .skipped => false
  | _ => true

def extRefused : ExtOutcome → Bool
  | .result false true => true
  | _ => false

-- cite: attestation/policy/policy.go:877-959 sha256:f3dfa40b0d62d9ff031a9a767a118977f64a597ca76250e3493dcdea20bf5869
/-- `policyOk` covers everything before evaluation: options, expiry,
`Validate`, `checkStepAbout`, the appliesTo and waiver/additions refusals,
reading policy inputs and scoping, trust bundles (policy.go). A waived step
(policy_inputs_verify.go) is outside this model. -/
def verify (policyOk : Bool) (steps : List StepSummary) (exts : List ExtOutcome) : VerifyOutcome :=
  if !policyOk then .failed false
  -- cite: attestation/policy/policy.go:805-811 sha256:5d8b4f80eedf5aca5d0917f04c714b3e185bd27e0a9705fedddf1d91a3206cfe
  else if exts.any isExtErr then .failed false                                   -- policy.go
  else if steps.any (fun s => !s.hasPassed && s.refusal) || exts.any extRefused
    -- cite: attestation/policy/policy.go:844-846 sha256:933f639fffb9e3fe1432919165b72b194ac14b5f681f816c01cd4f471a7e76ed
    -- cite: attestation/policy/policy.go:888-917 sha256:cfee072d06f1ff6ddf0165b79bb2d570d5a311aadd37c14c29a8bb7bfb4800cf
    -- cite: attestation/policy/regorefusal.go:33-45 sha256:93d80ba472d31d6108b51b5208b745b9172ce7a943358feca21eed76028dd87f
    then .failed true                                                            -- policy.go
  else .accepted (steps.all StepSummary.analyze && exts.all extAnalyze &&
      -- cite: attestation/policy/policy.go:1013-1049 sha256:23a9935ae83a667091442b8b66e1837bcd21fc6bcd214893e7f5a71e47436881
      (!steps.isEmpty || exts.any extVerified))                                  -- policy.go

-- cite: attestation/policy/policy.go:1013-1049 sha256:23a9935ae83a667091442b8b66e1837bcd21fc6bcd214893e7f5a71e47436881
/-- A completed passing verdict needs every step to analyze true, every
external to analyze true, and at least one real obligation (no vacuous pass,
GHSA-rgp5-33mp-jhfm, policy.go). -/
theorem verify_accepts_iff (policyOk : Bool) (steps : List StepSummary) (exts : List ExtOutcome) :
    verify policyOk steps exts = .accepted true ↔
      policyOk = true ∧ (∀ x ∈ exts, isExtErr x = false) ∧
        (∀ s ∈ steps, ¬ (s.hasPassed = false ∧ s.refusal = true)) ∧ (∀ x ∈ exts, extRefused x = false) ∧
        (∀ s ∈ steps, s.analyze = true) ∧ (∀ x ∈ exts, extAnalyze x = true) ∧
        (steps ≠ [] ∨ ∃ x ∈ exts, extVerified x = true) := by
  unfold verify
  cases hp : policyOk <;> simp only [Bool.not_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
    reduceCtorEq, false_and, true_and, false_iff, not_false_eq_true]
  by_cases h1 : exts.any isExtErr = true
  · simp only [h1, ↓reduceIte, reduceCtorEq, false_iff, not_and]
    intro hn
    simp only [List.any_eq_true] at h1
    obtain ⟨x, hx, hxe⟩ := h1
    rw [hn x hx] at hxe; cases hxe
  · simp only [h1, Bool.false_eq_true, ↓reduceIte]
    have h1' : ∀ x ∈ exts, isExtErr x = false := by
      intro x hx; simp only [List.any_eq_true, not_exists, not_and, Bool.not_eq_true] at h1; exact h1 x hx
    by_cases h2 : (steps.any (fun s => !s.hasPassed && s.refusal) || exts.any extRefused) = true
    · simp only [h2, ↓reduceIte, reduceCtorEq, false_iff, not_and]
      intro _ hs hx
      simp only [Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not,
        Bool.not_true] at h2
      rcases h2 with ⟨s, hs', hsp, hsr⟩ | ⟨x, hx', hxr⟩
      · exact (hs s hs' hsp hsr).elim
      · rw [hx x hx'] at hxr; cases hxr
    · simp only [h2, Bool.false_eq_true, ↓reduceIte, VerifyOutcome.accepted.injEq]
      simp only [Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not,
        Bool.not_true, not_or, not_exists, not_and, Bool.not_eq_true] at h2
      obtain ⟨h2a, h2b⟩ := h2
      simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_eq_eq_not,
        Bool.not_true, List.isEmpty_eq_false_iff, List.any_eq_true]
      constructor
      · intro ⟨⟨ha, hb⟩, hc⟩
        refine ⟨h1', fun s hs ⟨hsp, hsr⟩ => ?_, h2b, ha, hb, hc⟩
        have := h2a s hs hsp; rw [hsr] at this; cases this
      · intro ⟨_, _, _, ha, hb, hc⟩
        exact ⟨⟨ha, hb⟩, hc⟩

/-- A refusal never becomes a completed verdict, pass or fail. -/
theorem refusal_is_not_a_verdict (policyOk : Bool) (steps : List StepSummary) (exts : List ExtOutcome)
    (s : StepSummary) (hs : s ∈ steps) (hnp : s.hasPassed = false) (hr : s.refusal = true)
    (hext : ∀ x ∈ exts, isExtErr x = false) (hpol : policyOk = true) :
    verify policyOk steps exts = .failed true := by
  unfold verify
  have h1 : exts.any isExtErr = false := by
    simp only [List.any_eq_false]; intro x hx; simp [hext x hx]
  have h2 : (steps.any (fun s => !s.hasPassed && s.refusal) || exts.any extRefused) = true := by
    simp only [Bool.or_eq_true, List.any_eq_true]
    exact Or.inl ⟨s, hs, by simp [hnp, hr]⟩
  simp [hpol, h1, h2]

/-- An optional external whose only candidate's Rego ran out of its deadline
makes the verify a refusal, not a completed FAILED verdict: `refusedAIResults`
returns the `ErrRegoEvaluationRefused` (policy.go, #9872). -/
theorem optional_external_rego_deadline_is_refusal :
    let env : Envelope := ⟨false, false, false, true, true, false, .refused, .pass⟩
    verify true [] [external false [env]] = .failed true := by
  decide

/-! ## The instantiated statement: the real evaluators plugged in -/

/-- The evaluators are the modelled ones: Rego is `Rego.eval` over the
attestation's modules under some OPA run, AI is `Ai.gate` over the
attestation's AI policies under some provider outcome. No premise on the
provider: `EvaluateAIPolicyWithProvider` enforces the provider contract
itself (`Ai.checked_contract`, #9873). -/
@[hypothesis] structure RealEvaluators (ev : Evaluators) : Prop where
  rego : ∀ a e, ∃ rd run, ev.rego a e = Rego.eval rd e.rego run ∧
    (ev.rego a e = .pass → e.rego = [] ∨ ∀ m ∈ e.rego, run.deny m.pkg = .collection 0)
  ai : ∀ a e, ∃ out, ev.ai a e = Ai.gate e.ai out ∧
    (ev.ai a e = .pass → e.ai = [] ∨ (out.rs.length = e.ai.length ∧ ∀ r ∈ out.rs, r.status = "PASS"))

/-- Build `RealEvaluators` from the model functions. -/
theorem realEvaluators_of (ev : Evaluators)
    (hr : ∀ a e, ∃ rd run, ev.rego a e = Rego.eval rd e.rego run)
    (ha : ∀ a e, ∃ out, ev.ai a e = Ai.gate e.ai out) :
    RealEvaluators ev where
  rego a e := by
    obtain ⟨rd, run, h⟩ := hr a e
    refine ⟨rd, run, h, fun hp => ?_⟩
    rw [h] at hp
    rcases (Rego.eval_pass_iff rd e.rego run).1 hp with h' | ⟨_, _, _, _, h', _⟩
    · exact Or.inl h'
    · exact Or.inr h'
  ai a e := by
    obtain ⟨out, h⟩ := ha a e
    refine ⟨out, h, fun hp => ?_⟩
    rw [h] at hp
    rcases Ai.gate_pass_all_pass e.ai out hp with h' | ⟨hl, hs, _⟩
    · exact Or.inl h'
    · exact Or.inr ⟨hl, hs⟩

/-- **evaluators_fail_closed.** A collection passes the step gate only if, for
every required attestation and every attestor of its type, every Rego module
yielded an empty `deny` and every AI policy was answered with a literal
`PASS`, one per policy. No error, timeout, undefined `deny`, missing-field
admit, unread `allow`, malformed reply, provider outage, refusal, answer from
another model or unparseable typed answer can produce a pass. -/
theorem evaluators_fail_closed (ev : Evaluators) (hreal : RealEvaluators ev)
    (s : Step) (c : Collection) (h : gate ev s c = .passed) :
    c.name = s.name ∧ s.expected ≠ [] ∧ c.errors = false ∧
      ∀ e ∈ s.expected, attestorsOf c e.type ≠ [] ∧ ∀ a ∈ attestorsOf c e.type,
        ev.rego a e = .pass ∧ ev.ai a e = .pass ∧
        (e.rego = [] ∨ ∃ rd run, ev.rego a e = Rego.eval rd e.rego run ∧
          ∀ m ∈ e.rego, run.deny m.pkg = .collection 0) ∧
        (e.ai = [] ∨ ∃ out, ev.ai a e = Ai.gate e.ai out ∧
          out.rs.length = e.ai.length ∧ ∀ r ∈ out.rs, r.status = "PASS") := by
  obtain ⟨hn, hne, herr, hall⟩ := (gate_passed_iff ev s c).1 h
  refine ⟨hn, hne, herr, fun e he => ⟨(hall e he).1, fun a ha => ?_⟩⟩
  obtain ⟨hr, hai⟩ := (hall e he).2 a ha
  refine ⟨hr, hai, ?_, ?_⟩
  · obtain ⟨rd, run, hev, himp⟩ := hreal.rego a e
    rcases himp hr with h' | h'
    · exact Or.inl h'
    · exact Or.inr ⟨rd, run, hev, h'⟩
  · obtain ⟨out, hev, himp⟩ := hreal.ai a e
    rcases himp hai with h' | h'
    · exact Or.inl h'
    · exact Or.inr ⟨out, hev, h'⟩

/-! ### The hypothesis is satisfiable, and the gate both passes and refuses under it -/

/-- An OPA run with no fault, an empty `deny` for every package, a clean probe. -/
def cleanRun : Rego.OpaRun :=
  ⟨false, false, fun _ => .collection 0, fun _ => none, .clean⟩

/-- The same run, but package `p` denies with one message. -/
def denyRun : Rego.OpaRun :=
  ⟨false, false, fun _ => .collection 1, fun _ => none, .clean⟩

/-- The modelled evaluators on those runs, with no AI policy and an empty,
successful provider outcome. -/
def realEv (run : Rego.OpaRun) : Evaluators :=
  ⟨fun _ e => Rego.eval false e.rego run, fun _ e => Ai.gate e.ai ⟨[], none⟩⟩

def realMod : Rego.Module := ⟨"m", "p", true, false⟩
def realStep : Step := ⟨"build", [⟨"t", [realMod], []⟩]⟩
def realColl : Collection := ⟨"build", false, [⟨1, "t"⟩]⟩

/-- `evaluators_fail_closed` is not vacuous: `RealEvaluators` holds of two
evaluator pairs, the gate passes under the clean run, and refuses under the
denying one. -/
@[witness RealEvaluators] theorem realEvaluators_inhabited :
    RealEvaluators (realEv cleanRun) ∧ RealEvaluators (realEv denyRun) ∧
      gate (realEv cleanRun) realStep realColl = .passed ∧
      gate (realEv denyRun) realStep realColl ≠ .passed :=
  ⟨realEvaluators_of _ (fun _ e => ⟨false, cleanRun, rfl⟩) (fun _ e => ⟨⟨[], none⟩, rfl⟩),
   realEvaluators_of _ (fun _ e => ⟨false, denyRun, rfl⟩) (fun _ e => ⟨⟨[], none⟩, rfl⟩),
   by decide, by decide⟩

end CilockEvaluators.Gate
