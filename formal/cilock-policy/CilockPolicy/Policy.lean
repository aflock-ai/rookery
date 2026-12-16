/-
  CilockPolicy.Policy: the signed policy document and the verify options.
  Field-for-field with `policy.go` and `step.go`, except the plain-language
  documentation fields (Policy.description, Step.title/description,
  RegoPolicy.checks), which verification never reads, and Step.optional with
  ExternalAttestation.attestationsFrom (external_attestations_from.go), which
  this model does not carry yet: a policy using them is outside the model.
  Step.waiver and Policy.additions (policy v0.4, waiver.go) are not carried
  either: formal/policy-exceptions models them, and a policy that declares
  them is outside this model.
  Policy.humanRequest is not carried because no verifier path reads it: it is
  the human-request evaluator's alone, and the push verdict is independent of
  it (cilock-evaluators Rego.lean, pushVerdict_ignores_humanRequest).
  Policy.evidenceCarry (evidence_carry.go) is likewise read by the platform that evaluates a
  release, after this engine answered for the pushed commit, and never by the engine: it changes
  no verdict here (formal/direct-review EvidenceCarry.lean models it).
  -- cite: attestation/policy/policy.go:51-87 sha256:7a2e42f7b73ba98e87769598bbe8836687c3f957b43dd7a232ca7310ef59ae53
  -- cite: attestation/policy/step.go:39-163 sha256:17e93207d5e072ec8f0ad19d4a1d4f1fd55f181f5cf91186b66ac5bad08122c2
-/
import CilockPolicy.Types

namespace CilockPolicy

/-- CertConstraint (`constraints.go`). `exts` lists the Fulcio extension
    constraints; an empty value is "no constraint" for that field. The
    `edipis`, `subjects` and `issuers` pins (#24733) are not modelled: each adds a
    conjunct to Check and only narrows acceptance (see `ccCheck`).
    -- cite: attestation/policy/constraints.go:109-145 sha256:f73f4aa2432f6a5acba424e9061996262c07d2bcb19dc37c1b8f7e1b5eca50f3
    -/
structure CertConstraint where
  cn     : String := ""
  dns    : List String := []
  emails : List String := []
  orgs   : List String := []
  uris   : List String := []
  roots  : List RootId := []
  exts   : List (String × String) := []
  oids   : List String := []
  /-- MinAssuranceLevel: "" for no constraint, else aal1 | aal2 | aal3. -/
  minAssurance : String := ""
deriving DecidableEq, Repr

/-- CertConstraint.IsSet (`constraints.go`): anything but the zero value.
  -- cite: attestation/policy/constraints.go:153 sha256:76e124931953bfa3be191751652b90cbc17bcbe064713d643da240af1ea56de4
-/
def CertConstraint.isSet (cc : CertConstraint) : Bool := cc != {}

/-- Functionary (`step.go`). `type` is kept because the policy carries it,
    but Functionary.Validate never reads it (`step.go`).
    -- cite: attestation/policy/step.go:269-273 sha256:251824ce2b22fae1d014c8b22c100a52ffc12333f578412ee09f2525d2c473ad
    -- cite: attestation/policy/step.go:727-762 sha256:0be8c018de52408f0de33beca61fbfe26205cd40a30256af8907a9cef64a529c
    -/
structure Functionary where
  type      : String := "root"
  keyId     : String := ""
  cc        : CertConstraint := {}
deriving DecidableEq, Repr

/-- One required attestation. `gate` names the opaque Rego+AI bundle
    (`step.go`); its semantics is a model parameter.
    -- cite: attestation/policy/step.go:367-371 sha256:e5a7ca0bacf2e8bc2d6cdb93e579d2eacd4b25db87bf0283aadde46f3de646ca
    -/
structure AttReq where
  type : String
  gate : Nat
deriving DecidableEq, Repr

/-- TimestampConstraint (timestamp_constraint.go). `maxAge` in seconds. -/
structure TsConstraint where
  notBefore : Option Time := none
  notAfter  : Option Time := none
  maxAge    : Option Nat  := none
deriving DecidableEq, Repr

/-- Step (`step.go`). The map key is taken to equal `name` (`validate.go`; the engine refuses a mismatch under EnforceStepNameCoherence, `policy.go`).
  RequiredArtifacts (#9946) is not modelled: every step here has none, which
  the engine treats as no requirement. Threshold is not modelled either: every
  step here leaves it at 0, the any-one-functionary rule `triage` (Trust.lean)
  states; a threshold above 1 only rejects more (checkThreshold, threshold.go).
  -- cite: attestation/policy/step.go:39-163 sha256:17e93207d5e072ec8f0ad19d4a1d4f1fd55f181f5cf91186b66ac5bad08122c2
  -- cite: cilock/internal/policy/validate.go:513-516 sha256:16297b0f0b687d9a6ecf5d5b872937a20dd90d2d3c4077e1a1edfeaf55b0ac90
  -- cite: attestation/policy/policy.go:572 sha256:5839f38abbb0838072bd486680ea33d28649db7abff272bc900592e4c49a76a6
-/
structure Step where
  name             : String
  functionaries    : List Functionary
  atts             : List AttReq
  artifactsFrom    : List String := []
  attestationsFrom : List String := []
  externalFrom     : List String := []
  /-- Globs naming materials this step may consume without an upstream
      producer. Read only by the artifact pass (`untrackedOk`, Verify.lean),
      and only when `Options.enforceUntracked` holds (#9815).
  -- cite: attestation/policy/step.go:91 sha256:9461a2d8c0ca10919d3d7fff039c7e47493a76f35cb49ecef582e8ca96fed3ef
  -/
  allowedUntracked : List String := []
  tsc              : Option TsConstraint := none
  about            : String := ""
deriving DecidableEq, Repr

/-- ExternalAttestation (`step.go`). CommitSubject (#10067) is not modelled,
  and neither are ChildPolicyDigest and TimestampConstraint (nested externals,
  where the newest admitted VSA decides; modelled in formal/cilock-evaluators
  Nested.lean). Every external here sets none of them, nor signerInput (which only adds the verified
  signers to the rego input): the stock semantics.
  -- cite: attestation/policy/step.go:174-224 sha256:19c659c77e9ac454957931c8c70c92786c780955daeb09176fd9d42906fd88b1
-/
structure External where
  name          : String
  predicateType : String
  functionaries : List Functionary
  gate          : Nat
  required      : Bool := true
deriving DecidableEq, Repr

/-- Policy (`policy.go`). Steps are listed in the engine's topological
    order (`policy.go`); see `stepsOrdered`.
    -- cite: attestation/policy/policy.go:51-87 sha256:7a2e42f7b73ba98e87769598bbe8836687c3f957b43dd7a232ca7310ef59ae53
    -- cite: attestation/policy/policy.go:691-747 sha256:d3d162656defee17a14273bb468cef2b2f65146073be5f3915fd09469454410e
    -/
structure Policy where
  expires   : Time
  roots     : List RootId
  tsas      : List RootId
  keys      : List KeyId
  steps     : List Step
  externals : List External := []
  /-- Decoded from a v0.2 envelope (payloadVersion, `policy.go`).
  -- cite: attestation/policy/policy.go:80 sha256:abe59f66ce355085caa8307e04b434b483c683f1d6c82d0ee852d543f5d72ae7
  -/
  v02       : Bool := false
deriving DecidableEq, Repr

/-- HardeningOptions (`hardening.go`). The library default is all false;
    the cilock CLI sets all true (`hardening.go`) except
    EnforceTimestampSignerFreshness (`sigFresh`), which ships off pending a
    replay: it is outside EnforcedHardening, so `Hardening.enforce` leaves it
    false. RejectUnknownConstraintMembers
    (#13103) is not modelled: it gates DecodePolicyEnvelope, and this model
    starts from a decoded Policy. RejectDemoKey is not modelled either: it
    refuses the public demo key in PublicKeyVerifiers, before any functionary
    check this model covers. RequireDeclaredAlgorithms (off, pending) is not
    modelled for the same reason: it refuses an undeclared publickeys entry
    or root when PublicKeyVerifiers or TrustBundles loads it. EnforceRegoComparableTypes and
    EnforceRegoTraceUndefined (both off, pending a replay) only add Rego
    refusals beside the missing-field check that runs after an admit; the
    evaluator model takes the combined report as an input.
    -- cite: attestation/policy/hardening.go:41-197 sha256:c80bdadd94f0efff97e6cc8a6c7bdc812155f30026fa0e1ff5af202b47452115
    -- cite: cilock/cli/hardening.go:54-66 sha256:5bf7dcd3cc6f05480ecd9a6bba75fc3e49df12329a3bab28bca55de8941966e3
    -- cite: attestation/policy/hardening.go:114-140 sha256:418f22a49c2ea2b2d85a833441e240f82141fb5b4d076ba7bf91f10b92ea3c1d
    -/
structure Hardening where
  keyIdCC       : Bool   -- EnforceCertConstraintOnKeyIDMatch (R3_184)
  emptyField    : Bool   -- RejectEmptyConstraintEmptyField   (R3_181)
  dupRego       : Bool   -- RejectDuplicateRegoPackage (Rego internals: evaluator model)
  nameCoherence : Bool   -- EnforceStepNameCoherence (R3_185/187/209)
  sigFresh      : Bool   -- EnforceTimestampSignerFreshness (signer credential bounds maxAge/notBefore)
deriving DecidableEq, Repr

def Hardening.enforce : Hardening := ⟨true, true, true, true, false⟩
def Hardening.warn    : Hardening := ⟨false, false, false, false, false⟩

/-- `h` is at least as strict as `g` on every flag. -/
def Hardening.le (g h : Hardening) : Prop :=
  (g.keyIdCC → h.keyIdCC) ∧ (g.emptyField → h.emptyField) ∧ (g.nameCoherence → h.nameCoherence) ∧
    (g.sigFresh → h.sigFresh)

/-- verifyOptions (`policy.go`) plus the verify clock.
  -- cite: attestation/policy/policy.go:296-351 sha256:c77ef67365defee8675aca96af14ae74b245146b40f643388a549d82cc1f3e8d
-/
structure Options where
  now       : Time
  seeds     : List String
  skew      : Nat := 0
  commit    : Option String := none
  maxFanout : Nat := 0
  requireAll : Bool := false
  /-- Round bound for the joint fixed point of `verifyFixed` (the proposed
      #9813 semantics). Not settling within it is a failure. -/
  fixFuel   : Nat := 64
  /-- HardeningOptions.EnforceAllowedUntracked (#9815). The other hardening
      flags live in `Hardening`; this one is read only by the artifact pass,
      which takes `Options`, so it sits here. Default on, as in
      EnforcedHardening, which the cilock CLI and Judge install. The library
      zero value (`Hardening.warn`) has it off, and the oracle turns it off
      for a "warn" case (Main.lean).
      -- cite: attestation/policy/hardening.go:168-178 sha256:3fe9cbf9360d47f3087c985c968d068dfd0a5e7d2a22e4e1183c9c6ee5189847
      -/
  enforceUntracked : Bool := true
  /-- The engine's spelling classes, as directed pairs (attestor type, a
      spelling it also registers under): `attestation.EquivalentTypes`. The
      gate files every attestor under each spelling of its type, so a policy
      naming a witness.dev URI meets the aflock.ai attestation, and an upgraded
      type reads as the type it upgrades (one way). The relation is an engine
      constant; the model takes it as input so it is never hand-mirrored, and
      the differential test passes the engine's own. `[]` is the exact gate.
      -- cite: attestation/legacy.go:160-204 sha256:58fc8f1846276e36e986b2576013a10c239cf583d2c8489fb2535a619eb63690
      -/
  typeEqv : List (String × String) := []
  /-- The SLSA provenance check (#9827, Slsa.lean) is on. The engine has no
      switch for it: it always runs. This is the reference the monotonicity
      theorem and the differential's sensitivity check compare against (the
      engine before #9827), and every verdict the engine is held to leaves it
      on. -/
  slsa : Bool := true
deriving DecidableEq, Repr

end CilockPolicy
