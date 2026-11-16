/-
  CilockPolicy.SlsaProofs: what the SLSA provenance check (Slsa.lean, #9827)
  buys once it is part of the verdict.

  `policy_sound` already carries it: `Admitted.slsaOk` says a survivor passed
  `stepSlsaOk`. This file unpacks that into the statement a reader wants (every
  provenance attestation in a surviving collection is backed by a signer the
  step's functionaries admitted), proves the refusal properties the code
  claims, shows the check only ever refuses, and pins each shape by a trace the
  kernel decides.
-/
import CilockPolicy.NonVacuity
import CilockPolicy.LinkingOptions

namespace CilockPolicy.SlsaProofs
open CilockPolicy CilockPolicy.Fixtures CilockPolicy.TrustCounterexamples

/-! ## What an admitted attestation says -/

/-- Everything `checkSLSAProvenance` guarantees about one attestation known by
    the types `ts`, against the signers `sig`. -/
def Backed (ts : List String) (b : Builder) (sig : List Verifier) : Prop :=
  slsaLegacyType ∉ ts ∧
  (slsaV1Type ∈ ts →
    b ≠ .malformed ∧ b ≠ .ambiguous ∧ b ≠ .invalid ∧
    (∀ id ex, b = .node id ex →
      ex = true ∧ ∃ v ∈ sig, ∃ c, v.cred = .cert c ∧ c.uris = [id]) ∧
    (∀ s, b = .id s → claimsWorkflow s = true →
      ∃ v ∈ sig, ∃ c, v.cred = .cert c ∧ (c.exts.lookup buildSignerKey).getD "" = s))

theorem slsaOk_backed {ts : List String} {b : Builder} {sig : List Verifier}
    (h : slsaOk ts b sig = true) : Backed ts b sig := by
  unfold slsaOk slsaRefusal at h
  by_cases hl : ts.any (· == slsaLegacyType) = true
  · simp [hl] at h
  · have hl' : slsaLegacyType ∉ ts := by simpa using hl
    refine ⟨hl', fun hv => ?_⟩
    have hp : ¬ (!ts.any (· == slsaV1Type)) = true := by simpa using hv
    simp only [hl, hp, Bool.false_eq_true, ite_false] at h
    cases b with
    | absent => exact ⟨by simp, by simp, by simp, by simp, by simp⟩
    | malformed => simp at h
    | ambiguous => simp at h
    | invalid => simp at h
    | node id ex =>
      dsimp only at h
      split at h
      · rename_i hb
        simp only [Bool.and_eq_true, nodeBacked, List.any_eq_true] at hb
        obtain ⟨hex, v, hv, hc⟩ := hb
        refine ⟨by simp, by simp, by simp, ?_, by simp⟩
        intro id' ex' heq
        cases heq
        refine ⟨hex, v, hv, ?_⟩
        cases hcred : v.cred with
        | key k => simp [hcred] at hc
        | cert c => exact ⟨c, rfl, by simpa [hcred] using hc⟩
      · simp at h
    | id s =>
      dsimp only at h
      split at h
      · rename_i hb
        refine ⟨by simp, by simp, by simp, by simp, ?_⟩
        intro s' heq hcl
        cases heq
        simp only [Bool.or_eq_true, Bool.not_eq_true'] at hb
        rcases hb with hb | hb
        · rw [hb] at hcl; cases hcl
        · simp only [workflowBacked, List.any_eq_true] at hb
          obtain ⟨v, hv, hc⟩ := hb
          refine ⟨v, hv, ?_⟩
          cases hcred : v.cred with
          | key k => simp [hcred] at hc
          | cert c => exact ⟨c, rfl, by simpa [hcred] using hc⟩
      · simp at h

/-- A signer in `validFunctionaries` verified and matched one of the step's
    functionaries: the backing signer is the functionary's, not any signature
    on the envelope. -/
theorem validFunctionaries_admitted {h : Hardening} {p : Policy} {fs : List Functionary}
    {e : Envelope} {v : Verifier} (hv : v ∈ validFunctionaries h p fs e) :
    v ∈ verifiers p e ∧ ∃ f ∈ fs, fValidate h p.roots f v.cred = true := by
  simp only [validFunctionaries, List.mem_filter, List.any_eq_true] at hv
  exact ⟨hv.1, hv.2⟩

/-- Every attestation of a collection the step gate admits is backed against
    the step's functionary-matched signers, whether the step requires it or not. -/
theorem stepSlsaOk_backed {h : Hardening} {p : Policy} {s : Step} {e : Envelope}
    (hok : stepSlsaOk h p s e = true) :
    ∀ a ∈ e.payload.attestors,
      Backed [a.type] a.builder (validFunctionaries h p s.functionaries e) := by
  simp only [stepSlsaOk, List.all_eq_true] at hok
  exact fun a ha => slsaOk_backed (hok a ha)

theorem extSlsaOk_backed {h : Hardening} {p : Policy} {x : External} {e : Envelope}
    (hok : extSlsaOk h p x e = true) :
    Backed [x.predicateType, e.payload.predicateType] e.payload.predBuilder
      (validFunctionaries h p x.functionaries e) :=
  slsaOk_backed hok

/-- **slsa_sound.** A passing `verifyFixed` (the SLSA check on) has a joint
    fixed point on which every attestation of every surviving collection is
    backed: no pre-#9827 provenance type, a readable and parseable builder, a
    node id only when some functionary-matched certificate carries exactly it
    as its one URI SAN, and a workflow identity only when some
    functionary-matched certificate carries it as its Build Signer URI.
    A raw or KMS key backs nothing. Every external that passes is backed the
    same way, and a required external has such a candidate. -/
theorem slsa_sound {rego : Rego} {regoExt : RegoExt} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} (hs : o.slsa = true) (hpass : verifyFixed rego regoExt h p o E = true) :
    ∃ α F, JointFixed rego h p o E α F ∧
      (∀ s ∈ p.steps, ∀ e ∈ F.get s.name, ∀ a ∈ e.payload.attestors,
        Backed [a.type] a.builder (validFunctionaries h p s.functionaries e)) ∧
      (∀ x ∈ p.externals, x.required = true →
        ∃ e ∈ extPassed regoExt h p o E x,
          Backed [x.predicateType, e.payload.predicateType] e.payload.predBuilder
            (validFunctionaries h p x.functionaries e)) := by
  obtain ⟨_, α, F, hF, _, hall, hext⟩ := verifyFixed_spec hpass
  refine ⟨α, F, hF, ?_, ?_⟩
  · intro s hsm e he
    exact stepSlsaOk_backed ((hall s hsm e he).slsaOk hs)
  · intro x hx hreq
    have := hext x hx
    simp only [externalOk, hreq, Bool.not_true, Bool.false_and, Bool.or_false,
      Bool.not_eq_true', List.isEmpty_eq_false_iff] at this
    obtain ⟨e, he⟩ := List.exists_mem_of_ne_nil _ this
    refine ⟨e, he, extSlsaOk_backed ?_⟩
    simp only [extPassed, List.mem_filter, Bool.and_eq_true] at he
    have h1 := he.2.1.1.1.1.1
    simpa [hs] using h1

/-! ## Refusals the code claims -/

/-- **legacy_refused.** Any name the attestation is known by being the
    pre-#9827 spelling refuses it, whatever its body and signers. -/
theorem legacy_refused {ts : List String} (b : Builder) (sig : List Verifier)
    (hl : slsaLegacyType ∈ ts) : slsaOk ts b sig = false := by
  unfold slsaOk slsaRefusal
  have : ts.any (· == slsaLegacyType) = true := by simpa using hl
  simp [this]

/-- A collection carrying legacy provenance is never a survivor, whether or not
    the step asks for it. -/
theorem legacy_never_survives {rego : Rego} {regoExt : RegoExt} {h : Hardening} {p : Policy}
    {o : Options} {E : List Envelope} (hs : o.slsa = true)
    (hpass : verifyFixed rego regoExt h p o E = true) :
    ∃ α F, JointFixed rego h p o E α F ∧
      ∀ s ∈ p.steps, ∀ e ∈ F.get s.name, ∀ a ∈ e.payload.attestors, a.type ≠ slsaLegacyType := by
  obtain ⟨α, F, hF, hb, _⟩ := slsa_sound hs hpass
  refine ⟨α, F, hF, fun s hsm e he a ha heq => ?_⟩
  have := (hb s hsm e he a ha).1
  simp [heq] at this

/-- The refusal does not read the step's requirements. -/
theorem slsa_ignores_requirements (h : Hardening) (p : Policy) (s : Step) (ats : List AttReq)
    (e : Envelope) : stepSlsaOk h p { s with atts := ats } e = stepSlsaOk h p s e := rfl

/-- **keys_back_nothing.** A raw or KMS key has no certificate, so it backs
    neither a workflow identity nor a node. -/
theorem keys_back_nothing {sig : List Verifier} (hk : ∀ v ∈ sig, ∃ k, v.cred = .key k)
    (id : String) : workflowBacked id sig = false ∧ nodeBacked id sig = false := by
  constructor
  · cases hb : workflowBacked id sig
    · rfl
    · simp only [workflowBacked, List.any_eq_true] at hb
      obtain ⟨v, hv, hc⟩ := hb
      obtain ⟨k, hk'⟩ := hk v hv
      simp [hk'] at hc
  · cases hb : nodeBacked id sig
    · rfl
    · simp only [nodeBacked, List.any_eq_true] at hb
      obtain ⟨v, hv, hc⟩ := hb
      obtain ⟨k, hk'⟩ := hk v hv
      simp [hk'] at hc

/-- Key-signed provenance that claims a workflow identity is refused. -/
theorem key_signed_claim_refused {sig : List Verifier} (hk : ∀ v ∈ sig, ∃ k, v.cred = .key k)
    (s : String) (hc : claimsWorkflow s = true) :
    slsaOk [slsaV1Type] (.id s) sig = false := by
  have := (keys_back_nothing hk s).1
  simp [slsaOk, slsaRefusal, hc, this, slsaV1Type, slsaLegacyType]

/-- A node id is refused unless `ParseNodeSPIFFEID` took it exactly, whoever signed. -/
theorem node_inexact_refused (id : String) (sig : List Verifier) :
    slsaOk [slsaV1Type] (.node id false) sig = false := by
  simp [slsaOk, slsaRefusal, slsaV1Type, slsaLegacyType]

/-! ## The check only refuses -/

theorem passedFor_slsa_mono {rego : Rego} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} {s : Step} {ctx : Ctx} {e : Envelope}
    (he : e ∈ passedFor rego h p o E s ctx) :
    e ∈ passedFor rego h p { o with slsa := false } E s ctx := by
  unfold passedFor at he ⊢
  simp only [List.mem_filter, Bool.and_eq_true] at he ⊢
  exact ⟨he.1, he.2.1, by simp⟩

theorem extPassed_slsa_mono {regoExt : RegoExt} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} {x : External} {e : Envelope}
    (he : e ∈ extPassed regoExt h p o E x) :
    e ∈ extPassed regoExt h p { o with slsa := false } E x := by
  unfold extPassed at he ⊢
  simp only [List.mem_filter, Bool.and_eq_true] at he ⊢
  exact ⟨he.1, ⟨⟨⟨⟨⟨by simp, he.2.1.1.1.1.2⟩, he.2.1.1.1.2⟩, he.2.1.1.2⟩, he.2.1.2⟩, he.2.2⟩⟩

theorem externalOk_slsa_mono {regoExt : RegoExt} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} {x : External} (hx : externalOk regoExt h p o E x = true) :
    externalOk regoExt h p { o with slsa := false } E x = true := by
  simp only [externalOk, Bool.or_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff] at hx ⊢
  rcases hx with hx | hx
  · left
    obtain ⟨e, he⟩ := List.exists_mem_of_ne_nil _ hx
    exact List.ne_nil_of_mem (extPassed_slsa_mono he)
  · right
    exact hx

theorem phaseFrom_slsa_mono {rego : Rego} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} {α : Assign} {prev : State} :
    State.le (phaseFrom rego h p o E α prev) (phaseFrom rego h p { o with slsa := false } E α prev) := by
  intro n e he
  obtain ⟨s, hs, hfind, hmem⟩ := get_phaseFrom_any he
  unfold State.get phaseFrom
  rw [lookup_map_name, hfind]
  simpa using passedFor_slsa_mono hmem

theorem keep_slsa (o : Options) (b : Bool) : keep { o with slsa := b } = keep o := by
  cases o; rfl

theorem prunePass_slsa (p : Policy) (o : Options) (b : Bool) (st : State) :
    prunePass p { o with slsa := b } st = prunePass p o st := by
  simp only [prunePass, keep_slsa]

theorem pruneLoop_slsa (p : Policy) (o : Options) (b : Bool) :
    ∀ (n : Nat) (st : State), pruneLoop p { o with slsa := b } n st = pruneLoop p o n st
  | 0, _ => rfl
  | n + 1, st => by simp only [pruneLoop, prunePass_slsa, pruneLoop_slsa p o b n]

theorem prune_slsa (p : Policy) (o : Options) (st : State) (b : Bool) :
    prune p { o with slsa := b } st = prune p o st := pruneLoop_slsa p o b _ st

/-- **slsa_monotone.** For the verdict-monotone class (no attestationsFrom, no
    externalFrom, no fan-out; a timestamp constraint allowed), a verify that
    passes with the SLSA check on passes with it off: the check only refuses.
    The engine has no such switch, so this reads as "what #9827 added is a
    refusal and nothing else". -/
theorem slsa_monotone {rego : Rego} {regoExt : RegoExt} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} (hm : MonotoneTs p o)
    (hpass : verifyAsBuilt rego regoExt h p o E = true) :
    verifyAsBuilt rego regoExt h p { o with slsa := false } E = true := by
  have hn : ∀ s ∈ p.steps, s.externalFrom = [] := hm.2.1
  simp only [verifyAsBuilt, Bool.and_eq_true, List.any_eq_true, assignments_noExtFrom hn,
    List.mem_singleton, exists_eq_left] at hpass ⊢
  refine ⟨hpass.1, ?_⟩
  have hv := hpass.2
  rw [phaseAsBuilt_eq hm.1 []] at hv ⊢
  rw [prune_slsa]
  have hv' := verdictOn_mono (prune_mono (phaseFrom_slsa_mono (α := []) (prev := []))) hv
  simp only [verdictOn, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true',
    List.isEmpty_eq_false_iff, Bool.or_eq_true, List.any_eq_true] at hv' ⊢
  refine ⟨⟨hv'.1.1, fun x hx => externalOk_slsa_mono (hv'.1.2 x hx)⟩, ?_⟩
  rcases hv'.2 with h1 | ⟨x, hx, hxp⟩
  · exact Or.inl h1
  · right
    refine ⟨x, hx, ?_⟩
    obtain ⟨e, he⟩ := List.exists_mem_of_ne_nil _ hxp
    exact List.ne_nil_of_mem (extPassed_slsa_mono he)

/-! ## Non-vacuity: kernel-decided traces

One certificate policy (`latePol`: root `fulcio`, TSA `tsa`, step `build`, the
functionary `fB` that admits common name `b`). Each trace changes one thing. -/

def wf : String := "https://github.com/acme/app/.github/workflows/provenance.yml@refs/tags/v1"
def otherWf : String := "https://github.com/tenant/app/.github/workflows/ci.yml@refs/heads/main"
def nodeId : String := "spiffe://judge.example/tenant/t1/node/n1"

def prov (b : Builder) : Attestor := ⟨slsaV1Type, 7, none, b⟩
/-- A functionary-matched certificate whose Build Signer URI is `u`. -/
def bld (u : String) : Cert := { certB with exts := [(buildSignerKey, u)] }
def tok : List TsToken := [⟨"tsa", true, 5⟩]
def provEnv (as : List Attestor) (c : Cert) : Envelope :=
  env "p" (coll "build" as) [⟨.cert c, true, tok⟩]

/-- The attestation the step requires (`attT`) is there in every trace; the
    provenance attestor is an EXTRA one the step never asks for. -/
theorem provenance_backed_passes :
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov (.id wf)] (bld wf)] = true := by
  decide

theorem provenance_unbacked_refused :
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov (.id wf)] (bld otherWf)] = false := by
  decide

/-- The check is what refuses it: with it off (the engine before #9827) the
    same evidence passes. -/
theorem slsa_check_decides :
    verifyFixed rego regoExt .enforce latePol { opts with slsa := false }
      [provEnv [prov (.id wf)] (bld otherWf)] = true := by
  decide

/-- The legacy type is refused even with a signer that would back the builder. -/
theorem legacy_trace_refused :
    verifyFixed rego regoExt .enforce latePol opts
      [provEnv [⟨slsaLegacyType, 7, none, .id wf⟩] (bld wf)] = false ∧
    verifyFixed rego regoExt .enforce latePol { opts with slsa := false }
      [provEnv [⟨slsaLegacyType, 7, none, .id wf⟩] (bld wf)] = true := by
  decide

/-- A certificate that carries the Build Signer URI but matches none of the
    step's functionaries (common name `other`) backs nothing; the step's own
    matched signer names a different workflow. Swapping which certificate
    carries the URI flips the verdict. -/
def stranger : Cert := { bld wf with keyId := "o", cn := "other" }
def strangerEnv (matched : Cert) : Envelope :=
  env "p" (coll "build" [prov (.id wf)]) [⟨.cert matched, true, tok⟩, ⟨.cert stranger, true, tok⟩]

theorem unmatched_signer_does_not_back :
    verifyFixed rego regoExt .enforce latePol opts [strangerEnv (bld otherWf)] = false ∧
    verifyFixed rego regoExt .enforce latePol opts [strangerEnv (bld wf)] = true := by
  decide

/-- A raw key signing a provenance that claims a workflow identity. -/
theorem key_signed_claim_trace :
    verifyFixed rego regoExt .enforce (basePolicy [step "build"]) opts
      [env "p" (coll "build" [prov (.id wf)])] = false ∧
    verifyFixed rego regoExt .enforce (basePolicy [step "build"]) opts
      [env "p" (coll "build" [prov .absent])] = true := by
  decide

/-- Node builders: exact id and a certificate whose ONE URI SAN is the id pass;
    an inexact id, a second URI SAN, or a job certificate that only carries the
    id as a Build Signer URI do not. -/
def nodeCert : Cert := { certB with uris := [nodeId] }

theorem node_trace :
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov (.node nodeId true)] nodeCert] = true ∧
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov (.node nodeId false)] nodeCert] = false ∧
    verifyFixed rego regoExt .enforce latePol opts
      [provEnv [prov (.node nodeId true)] { nodeCert with uris := [nodeId, "https://x.example/y"] }] = false ∧
    verifyFixed rego regoExt .enforce latePol opts
      [provEnv [prov (.node nodeId true)] (bld nodeId)] = false := by
  decide

/-- A builder the check cannot read or parse is refused even with a backing signer. -/
theorem unreadable_builders_refused :
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov .malformed] (bld wf)] = false ∧
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov .ambiguous] (bld wf)] = false ∧
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov .invalid] (bld wf)] = false ∧
    verifyFixed rego regoExt .enforce latePol opts [provEnv [prov .absent] (bld wf)] = true := by
  decide

/-! ### Externals -/

def provExt : External :=
  { name := "prov", predicateType := slsaV1Type, functionaries := [fB], gate := 0 }
def extPol : Policy := { latePol with steps := [], externals := [provExt] }
def extEnv (ptype : String) (b : Builder) (c : Cert) : Envelope :=
  env "x" { coll "ext" with predicateType := ptype, predBuilder := b } [⟨.cert c, true, tok⟩]

theorem external_trace :
    verifyFixed rego regoExt .enforce extPol opts [extEnv slsaV1Type (.id wf) (bld wf)] = true ∧
    verifyFixed rego regoExt .enforce extPol opts [extEnv slsaV1Type (.id wf) (bld otherWf)] = false ∧
    verifyFixed rego regoExt .enforce extPol { opts with slsa := false }
      [extEnv slsaV1Type (.id wf) (bld otherWf)] = true := by
  decide

/-- An external asked for under the legacy type is refused though its signer
    would back the builder. -/
theorem external_legacy_trace :
    verifyFixed rego regoExt .enforce { extPol with externals := [{ provExt with predicateType := slsaLegacyType }] }
      opts [extEnv slsaLegacyType (.id wf) (bld wf)] = false := by
  decide

/-- An optional external that is present and refused still fails the verify:
    a refused candidate is a rejection, not an absence. -/
theorem external_optional_refused :
    verifyFixed rego regoExt .enforce { extPol with externals := [{ provExt with required := false }] }
      opts [extEnv slsaV1Type (.id wf) (bld otherWf)] = false := by
  decide

end CilockPolicy.SlsaProofs
