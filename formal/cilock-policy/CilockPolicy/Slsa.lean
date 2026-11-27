/-
  CilockPolicy.Slsa: the SLSA provenance check (#9827) as the verifier applies
  it, so that it is part of `verifyFixed` and not a sibling model.

  `checkSLSAProvenance` (attestation/policy/slsa_builder.go) judges ONE
  attestation: given the type names it is known by, its body and the signers.
  formal/ci-provenance models that function and binds it to the Go
  (`TestFormalDifferentialSLSABuilderIdentity`). What it does not say is WHERE
  the engine calls it and with WHICH signers, and that is what decides a
  verdict:

  * In the step gate (`gateOneContext`) it runs over EVERY attestation of the
    collection, required by the step or not, with the type the attestation is
    recorded under, and the signers are the collection's ValidFunctionaries:
    the verifiers that matched one of THIS step's functionaries, not every
    signature on the envelope. A refusal rejects the collection, so it is not a
    survivor and no downstream Rego reads it.
  * On an external it runs after the functionary match and before Rego, with
    the type the policy asked for and the statement's own type.
  * Two refusals formal/ci-provenance leaves out: an id `url.Parse` rejects,
    and an id that reads as an ALPS 2 node (backed only by a signer certificate
    whose single URI SAN is exactly that id, and never by a Build Signer URI).

  Boundaries. The JSON walk (`slsaBuilderID`) and the classifiers (`url.Parse`,
  `LooksLikeNode`, `ParseNodeSPIFFEID`) are observations, `Attestor.builder`
  (Types.lean). Lower-casing is ASCII (Go folds the Kelvin sign to `k`). A
  certificate's URI is compared as the string the case gives; Go compares
  `url.URL.String()`, which the differential's canonical ids round-trip. A cert
  whose extensions do not parse backs nothing in Go, and has no
  `BuildSignerURI` here, which is the same. `env.Attestor == nil` and the nested
  latest-decides marking (`mark(false)`) are not modelled.
-/
import CilockPolicy.Trust

namespace CilockPolicy

/-- The SLSA v1 predicate type, and the pre-#9827 spelling the engine refuses
    by name.
    -- cite: attestation/policy/slsa_builder.go:31-38 sha256:5c041ad0a06db989a05210f0204102816f4980eb6130c3ab7cd6735fdf042cc7
    -/
def slsaV1Type : String := "https://slsa.dev/provenance/v1"
def slsaLegacyType : String := "https://slsa.dev/provenance/v1.0"

/-- The key a certificate's Fulcio Build Signer URI (OID 1.3.6.1.4.1.57264.1.9)
    sits under in `Cert.exts`: the Go field name of `certificate.Extensions`
    (`checkExtensions` reads the same names). An absent extension reads "". -/
def buildSignerKey : String := "BuildSignerURI"

/-- Substring test over characters. -/
def containsSub (s sub : List Char) : Bool := go s
where
  go : List Char → Bool
    | [] => sub.isEmpty
    | c :: cs => sub.isPrefixOf (c :: cs) || go cs

/-- builderIDClaimsWorkflowIdentity: the id contains `/.github/workflows/`,
    compared in lower case.
    -- cite: attestation/policy/slsa_builder.go:125-138 sha256:4cb69ed794f4ff559dc5ecbb5d9b2842cd19701585ca002701ca5a07a63ab2bb
    -/
def claimsWorkflow (id : String) : Bool := containsSub (lower id) "/.github/workflows/".toList

/-- workflowBuilderBacked: some signer's certificate carries `id` as its
    Fulcio Build Signer URI. A raw or KMS key has no certificate.
    -- cite: attestation/policy/slsa_builder.go:187-204 sha256:f320a1d32395546e965a65075a2dbeaa102d8cc3a2d70624a5ac3c83d26913d2
    -/
def workflowBacked (id : String) (signers : List Verifier) : Bool :=
  signers.any fun v => match v.cred with
    | .cert c => (c.exts.lookup buildSignerKey).getD "" == id
    | .key _ => false

/-- nodeBuilderBacked: some signer's certificate has exactly one URI SAN,
    equal to `id`.
    -- cite: attestation/policy/slsa_builder.go:94-108 sha256:f4322e072e05930ec3a9f60b3984f5b11235a9b519bc0d89a3e378e77af3b3cf
    -/
def nodeBacked (id : String) (signers : List Verifier) : Bool :=
  signers.any fun v => match v.cred with
    | .cert c => c.uris == [id]
    | .key _ => false

/-- Why `checkSLSAProvenance` refuses. -/
inductive SlsaRefusal where
  | legacyType | malformed | ambiguousKey | invalidId | nodeUnbacked | workflowUnbacked
deriving DecidableEq, Repr

/-- checkSLSAProvenance on one attestation: any name it is known by being the
    legacy spelling refuses first, whatever the body; a non-provenance type is
    not read; SLSA v1 provenance is refused when its builder cannot be read or
    parsed, when a node-looking id is not exactly a node id some signer
    certificate carries as its one URI SAN, or when a workflow-identity id is
    no signer's Build Signer URI.
    -- cite: attestation/policy/slsa_builder.go:149-185 sha256:5d818bb4cb34eab6cd659eb08bafdc25f2ae7d68695f1994a9b148019588bbce
    -/
def slsaRefusal (types : List String) (b : Builder) (signers : List Verifier) :
    Option SlsaRefusal :=
  if types.any (· == slsaLegacyType) then some .legacyType
  else if !types.any (· == slsaV1Type) then none
  else match b with
    | .absent => none
    | .malformed => some .malformed
    | .ambiguous => some .ambiguousKey
    | .invalid => some .invalidId
    | .node id exact => if exact && nodeBacked id signers then none else some .nodeUnbacked
    | .id s => if !claimsWorkflow s || workflowBacked s signers then none else some .workflowUnbacked

def slsaOk (types : List String) (b : Builder) (signers : List Verifier) : Bool :=
  (slsaRefusal types b signers).isNone

/-- The step gate's loop: every attestation of the collection, under the type
    it is recorded as, against the ValidFunctionaries of this step. The
    refusal does not look at what the step requires.
    -- cite: attestation/policy/step.go:1351-1360 sha256:037662b20082b01f413456f6f7e842362143a5f9c9b7672f6214c1126840ee62
    -/
def stepSlsaOk (h : Hardening) (p : Policy) (s : Step) (e : Envelope) : Bool :=
  e.payload.attestors.all fun a =>
    slsaOk [a.type] a.builder (validFunctionaries h p s.functionaries e)

/-- The external check: after the functionary match, with the type the policy
    asked for and the statement's own type, against the verifiers that matched
    one of the external's functionaries.
    -- cite: attestation/policy/policy.go:2106-2112 sha256:2c04099655687808d106356022e3a7e78e8fd3bea3300c6dfe9dc993bf558a04
    -/
def extSlsaOk (h : Hardening) (p : Policy) (x : External) (e : Envelope) : Bool :=
  slsaOk [x.predicateType, e.payload.predicateType] e.payload.predBuilder
    (validFunctionaries h p x.functionaries e)

end CilockPolicy
