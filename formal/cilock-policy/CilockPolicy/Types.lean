/-
  CilockPolicy.Types: the shared vocabulary.

  Digest, signer identity (key / certificate), subject, signature and timestamp
  live here and nowhere else, so a later common library (the cilock master
  theorem, formal/cilock) can replace them by refinement. Nothing in this file
  decides trust: cryptographic and third-party facts are hypotheses in
  `CilockPolicy.Assumptions`, never definitions.

  Every field is the part of the Go value that a verification decision reads.
  Citations are to subtrees/rookery at origin/main d023787f95.
-/
namespace CilockPolicy

/-- Seconds. Go's time.Time, abstracted to a natural number. -/
abbrev Time := Nat
/-- cryptoutil.Verifier.KeyID(). For a raw key it is the policy key id; for an
    X.509 verifier it is the id of the certificate's public key. -/
abbrev KeyId := String
/-- An id in the policy's `roots` / `timestampauthorities` maps. -/
abbrev RootId := String

/-- One (algorithm, value) entry of a signed subject or a DigestSet. -/
structure Digest where
  alg   : String
  value : String
deriving DecidableEq, Repr

/-- An in-toto subject: name plus one digest (a multi-digest subject is several). -/
structure Subject where
  name   : String
  digest : Digest
deriving DecidableEq, Repr

/-- A DigestSet (cryptoutil/digestset.go): algorithm name -> value. -/
abbrev DigestSet := List (String × String)

/-- The X.509 leaf as the constraint check reads it (`constraints.go`).
    `chainsTo` abstracts chain building: the policy roots this leaf verifies to
    (cryptoutil.X509Verifier.BelongsToRoot).
    -- cite: attestation/policy/constraints.go:163-209 sha256:6948e6aefeabe0f4a48e65dbc83652559f49fd3c1822fe81785baad2d345aa71
    -/
structure Cert where
  keyId      : KeyId
  cn         : String
  dns        : List String
  emails     : List String
  orgs       : List String
  uris       : List String
  /-- Fulcio extension field name -> value (certificate.Extensions). -/
  exts       : List (String × String)
  policyOids : List String
  chainsTo   : List RootId
  notBefore  : Time
  notAfter   : Time
  /-- The decoded value of every occurrence of the platform Fulcio's
      assurance extension (OID 1.3.6.1.4.1.57264.1.100), in order. An
      occurrence that is not one UTF8String is recorded as a value no level
      parses from. -/
  acr        : List String := []
deriving DecidableEq, Repr

/-- An RFC 3161 token attached to one signature. `ok` is the TSA signature
    check over the DSSE signature bytes (timestamp.Verifier.Verify); `tsa` is the
    policy TSA root that check succeeded against. -/
structure TsToken where
  tsa  : RootId
  ok   : Bool
  time : Time
deriving DecidableEq, Repr

/-- The credential a DSSE signature presents: a raw key or a certificate. -/
inductive Cred where
  | key  (k : KeyId)
  | cert (c : Cert)
deriving DecidableEq, Repr

def Cred.keyId : Cred → KeyId
  | .key k  => k
  | .cert c => c.keyId

/-- One DSSE signature. `ok` is the signature check over PAE(payload) with the
    presented credential (`verify.go`, `verify.go`).
    -- cite: attestation/dsse/verify.go:321 sha256:a0a7dd9f9396524294eabc0736a9de050a854f65d6f98b727556cf3869a34ffe
    -- cite: attestation/dsse/verify.go:386 sha256:df1add63d18d6582fe33e436f9eec490dd9e4b98a47ae69497b428ab74dad56e
    -/
structure Sig where
  cred   : Cred
  ok     : Bool
  tokens : List TsToken
deriving DecidableEq, Repr

/-- What `checkSLSAProvenance` reads off the body of an attestation known by
    the SLSA provenance v1 type: `runDetails.builder.id`, read by exact key
    (`slsaBuilderID`), then classified by `url.Parse`, `spiffeid.LooksLikeNode`
    and `nodeevidence.ParseNodeSPIFFEID`. The JSON walk and the classifiers are
    observations here, as `Sig.ok` is: formal/ci-provenance models the walk and
    the workflow-identity test, and the differential feeds this model the
    classification the engine's own functions compute. A body with no
    `runDetails`, `builder` or `id` (or a null one) is `absent`: no claim.
    -- cite: attestation/policy/slsa_builder.go:206-239 sha256:5284b254ca5e741214935870322d3a66819e836960a27c9fb40a7284b09c88ec
    -/
inductive Builder where
  /-- No builder id (an absent or null runDetails, builder or id): no claim. -/
  | absent
  /-- A body, runDetails or builder that is not an object, or an id that is not a string. -/
  | malformed
  /-- A key on the path spelled twice or in another case (ErrSLSABuilderKeyAmbiguous). -/
  | ambiguous
  /-- An id `url.Parse` rejects (ErrSLSABuilderIDInvalid). -/
  | invalid
  /-- An id `spiffeid.LooksLikeNode` reads as an ALPS 2 node; `exact` is
      `ParseNodeSPIFFEID` accepting it. -/
  | node (id : String) (exact : Bool)
  /-- Any other id, which parses and does not look like a node. -/
  | id (s : String)
deriving DecidableEq, Repr

/-- One attestor inside a collection. `body` is an opaque content id: Rego and
    AI are modelled as opaque predicates over it. `commitHash` is the git
    attestor's `commithash` (`commit_binding.go`).
    -- cite: attestation/policy/commit_binding.go:171-203 sha256:fb78a0013d65e921a57ac9385e81db0f7d84f7626ef098c85ee36faeb57543ee
    -/
structure Attestor where
  type       : String
  body       : Nat
  commitHash : Option String
  /-- The builder of an attestation whose type is SLSA provenance v1; read
  by nothing else (`checkSLSAProvenance`, Slsa.lean). -/
  builder    : Builder := .absent
deriving DecidableEq, Repr

/-- A failed-attestor record: the attestor's name and a fixed failure class.
    No error text is recorded (#10618). -/
structure FailedRecord where
  name : String
  cls  : String
deriving DecidableEq, Repr

/-- The signed collection predicate (attestation.Collection) plus the facts the
    engine reads off its statement. -/
structure Collection where
  name           : String
  /-- predicateType is a collection type (v0.1, legacy or v0.2) and the
  collection's failure records are admissible for it: none on v0.1, and on
  v0.2 each a unique name with a fixed class (`policy.go`, `collection.go`,
  #10618).
  -- cite: attestation/policy/policy.go:2452 sha256:32acc744c41c20007bb510aceb723618e41c7cf67bc73a21152263978af7fcbc
  -- cite: attestation/policy/policy.go:2459-2461 sha256:d72ba5dba4f28675f9f4227f709a9efc4a731c5673b16b448ebd71fe489b6108
  -- cite: attestation/collection.go:46-48 sha256:b36bf1121f719aef5b9b289b1719ba03c79513799cb999d5cef6b2efaa67fa3b
  -- cite: attestation/collection.go:121-142 sha256:f28e64d8c4aa2a6965e06c09f0288fdf7e292f693d92687722e92f9b835685df
  -/
  isCollection   : Bool
  predicateType  : String
  subjects       : List Subject
  /-- The statement carries a hardened git attestation (SubjectMatchScope). -/
  hardenedGit    : Bool
  attestors      : List Attestor
  materials      : List (String × DigestSet)
  products       : List (String × DigestSet)
  /-- VerifyInlineLeaves succeeds (leaves fold to the signed root). -/
  leavesOk       : Bool
  /-- HasInlineMaterials: the empty material set is a signed commitment. -/
  inlineMaterials : Bool
  /-- Relationship edges (BackRefs). Recorded, never followed (`policy.go`).
  -- cite: attestation/policy/policy.go:1130-1135 sha256:02729af599c32c78c149bc44223b5c85ab327eaf880015995a092724246ced22
  -/
  backRefs       : List Digest
  /-- The attestors a v0.2 collection records as attempted and failed, by
  name and fixed class (`collection.go`, #10618). Never evidence: nothing in
  the engine reads them.
  -- cite: attestation/collection.go:159 sha256:4d352b5100ca8b62c7466452a6989d5457d94e7f0a9c33d17fe17f3fe90bdb9c
  -/
  failed         : List FailedRecord := []
  /-- For an external candidate (a bare predicate): the builder its
  predicate carries, read the way an attestor's is. Unused for a step
  collection. -/
  predBuilder    : Builder := .absent
deriving DecidableEq, Repr

/-- A DSSE envelope as a source returns it. `ref` is source-provided
    (a file path or an Archivista gitoid), not signed. -/
structure Envelope where
  ref     : String
  payload : Collection
  sigs    : List Sig
deriving DecidableEq, Repr

end CilockPolicy
