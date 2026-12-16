/-
  CilockPolicy.Verify: Policy.VerifyWithExternals (`policy.go`) as a
  total function over an evidence list.

  Two verdicts are defined over the same pieces:
  * `verifyAsBuilt`: the engine before #9860. The attestationsFrom Rego
    context is read from each dependency's Passed set BEFORE artifact pruning.
    Issue #9813. The engine on main is `verifyShipped` (Bound9813.lean): the
    union-acyclicity validator, then the round-bounded loop #9860 shipped.
  * `verifyFixed`: the same pipeline iterated to a JOINT fixed point: every
    step is re-gated with a context read from the dependencies' SURVIVING
    collections, until nothing changes. The soundness theorems are proved for
    this one; the as-built one is refuted in Counterexamples.lean.

  Modelling conventions (see README "Not modelled"):
  * `p.steps` is listed in the engine's topological order (`policy.go`),
    and step map keys equal Step.Name (`validate.go`; with the
    EnforceStepNameCoherence flag the engine refuses otherwise, `policy.go`).
  * Rego and AI are one opaque predicate per required attestation (`Rego`).
  * The search is the whole evidence list; the source's own filtering can only
    drop candidates and is re-checked by VerifiedSource (`verified.go`).
  * Every step is required: an optional step (`Step.optional`, read only by an
    external's attestationsFrom, `external_attestations_from.go`) is outside
    the model, as is that external.
  * Policy v0.4 additions and waivers (policy_inputs_verify.go) are modelled in
    formal/policy-exceptions, not here; a policy declaring them is outside this
    model.
  * A verify with an algorithm cutoff (`WithAlgorithmCutoff`,
    algorithm_cutoff.go, #25757) is outside this model: it drops refused
    signers at triage and can end the verify with no verdict.
  -- cite: attestation/policy/policy.go:876-1052 sha256:2af7dd329193a8e52eef5cfc23ace43b28492b9ddf982fcf8c04478de299e971
  -- cite: attestation/policy/policy.go:1169 sha256:a4f52c21c37d1b6f4419127ff56907d723d2667ce2ce793be8b0b9901e65dc71
  -- cite: attestation/policy/policy.go:1328 sha256:c2e494e031a8e25b0662fe4d1a69e0567568aa36eaf18bff7f72ddc8fc8d88c0
  -- cite: attestation/policy/policy.go:691-747 sha256:d3d162656defee17a14273bb468cef2b2f65146073be5f3915fd09469454410e
  -- cite: cilock/internal/policy/validate.go:513-516 sha256:16297b0f0b687d9a6ecf5d5b872937a20dd90d2d3c4077e1a1edfeaf55b0ac90
  -- cite: attestation/policy/policy.go:572 sha256:5839f38abbb0838072bd486680ea33d28649db7abff272bc900592e4c49a76a6
  -- cite: attestation/source/verified.go:555-656 sha256:e4f6400bd7c72288844b29d2f4bdfa7fec30cf1e39e3152749412527d054dd27
-/
import CilockPolicy.Slsa

namespace CilockPolicy

/-! ## Subjects: the anchor (`verified.go`, `digestset.go`)
  -- cite: attestation/source/verified.go:258-281 sha256:cbfc9088b890f03b7785f713cec48446e5b339bc10388dfb7e07330072e1ca47
  -- cite: attestation/cryptoutil/digestset.go:216-681 sha256:abeaf498c5237a990f7ecf8fc00a18380c745e230eb2c38ef849bdcdd758a078
-/

def isHexChar (c : Char) : Bool := c.isDigit || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')
def isHex (s : String) : Bool := !s.isEmpty && s.toList.all isHexChar

/-- git's all-zero object id (`gitNullOID`), written for "no such commit". -/
def gitNullOID : String := "0000000000000000000000000000000000000000"

/-- The exact hardened git attestation type (`hardenedGitAttestationType`). -/
def hardenedGitType : String := "https://aflock.ai/attestations/git/v0.1"

/-- isGitCommitSubject: the value is 40 hex and not the null object id, and
    the name is "commithash:<digest>" or "<hardened git type>/commithash:<digest>",
    where only the trailing 40 digest characters are compared case-folded and
    everything before them exactly as attested. -/
def gitCommitSubject (s : Subject) : Bool :=
  let n := s.name.toList
  let cut := n.length - 40
  s.digest.alg == "sha1" && s.digest.value.length == 40 && isHex s.digest.value &&
    lower s.digest.value != lower gitNullOID &&
    40 ≤ n.length &&
    (n.drop cut).map Char.toLower == lower s.digest.value &&
    (n.take cut == "commithash:".toList || n.take cut == (hardenedGitType ++ "/commithash:").toList)

/-- IsMatchableSubjectDigest under a statement's scope. The sha1 arm is the
    hardened-git commit subject (`gitCommitSubject`). -/
def matchable (hardenedGit : Bool) (s : Subject) : Bool :=
  (s.digest.alg == "sha256" && s.digest.value.length == 64 && isHex s.digest.value) ||
  ((s.digest.alg == "gitoid:sha256" || s.digest.alg == "dirHash") && s.digest.value != "") ||
  (hardenedGit && gitCommitSubject s)

/-- The algorithms a match key can name, in the order ParseSubjectDigestKey
    tries them (`subjectKeyAlgorithms`, `subject_key.go`). -/
def keyAlgorithms : List String := ["gitoid:sha256", "gitoid:sha1", "sha256", "dirHash", "sha1"]

/-- SubjectDigestKey: a subject digest is matched as `algorithm:value`, never by
    its value alone (#9816, fixed by #9863). -/
def subjectKey (s : Subject) : String := s.digest.alg ++ ":" ++ s.digest.value

/-- The algorithm a key names, if it is a key: a known algorithm, a colon, and
    a non-empty value (ParseSubjectDigestKey). -/
def keyAlg? (k : String) : Option String :=
  keyAlgorithms.find? fun a => (a ++ ":").toList.isPrefixOf k.toList && (a ++ ":").length < k.length

/-- The value half of a key, or the whole string for a bare value. -/
def keyValue (k : String) : List Char :=
  match keyAlg? k with
  | some a => k.toList.drop (a ++ ":").length
  | none => k.toList

/-- NormalizeSubjectSeed: a key is kept; a BARE value is bound to the one
    algorithm its shape proves, and nothing else. -/
def normSeed (seed : String) : String :=
  if (keyAlg? seed).isSome then seed
  else if seed.length == 64 && isHex seed then "sha256:" ++ seed
  else if seed.length == 40 && isHex seed then "sha1:" ++ seed
  else if "gitoid:blob:sha256:".toList.isPrefixOf seed.toList then "gitoid:sha256:" ++ seed
  else if "gitoid:blob:sha1:".toList.isPrefixOf seed.toList then "gitoid:sha1:" ++ seed
  else if "h1:".toList.isPrefixOf seed.toList then "dirHash:" ++ seed
  else seed

/-- The seed KEYS a collection's SIGNED subjects hit. policyverify renders each
    seed DigestSet as algorithm:value keys (`policyverify.go`), the verified
    source normalizes every seed and keys every subject the same way
    (`verified.go`), so a value recorded under one algorithm never matches a
    seed computed under another.
    -- cite: plugins/attestors/policyverify/policyverify.go:131-148 sha256:237f48662d314cab35a32b69eb277b293aa328896b84e717a3ce9548e4f5790b
    -/
def anchorHits (seeds : List String) (c : Collection) : List String :=
  (c.subjects.filter fun s => matchable c.hardenedGit s && (seeds.map normSeed).contains (subjectKey s)).map
    subjectKey

/-- payloadMatchesSubjects: at least one matchable signed subject's key is a seed. -/
def anchored (seeds : List String) (c : Collection) : Bool := !(anchorHits seeds c).isEmpty

/-- An attestor of type `a` meets a requirement for type `r`: the same type,
    or `r` is a spelling the engine files `a` under (`Options.typeEqv`). The
    engine registers each attestor under every `EquivalentTypes` spelling of
    its type and looks the requirement up by its own type.
    -- cite: attestation/policy/step.go:1363-1378 sha256:9d61aa8db2e2e8c86233453b4ab5ed671c3ee2b805b0b6640288caa20f7f7694
    -/
def typeMeets (o : Options) (a r : String) : Bool :=
  a == r || o.typeEqv.contains (a, r)

/-! ## Commit binding (`commit_binding.go`)
  -- cite: attestation/policy/commit_binding.go:117-161 sha256:759990ff6b7c845a5f64d9a74b44db17cd004635a671c3b0e59f7c358a2011b2
-/

def gitType : String := "https://aflock.ai/attestations/git/v0.1"

/-- The commithash of every git attestation, under every spelling the engine
    resolves to git/v0.1 (`ResolveLegacyType`): the witness.dev alias too, and
    no other type (a future git version is not git here). For git that class
    is exactly `typeMeets o _ gitType`, since git/v0.1 has only the alias and
    no rename, supersession or upgrade.
    -- cite: attestation/policy/commit_binding.go:27-31 sha256:8eb1bf3478dda82814ea113e31171a3998cd4b98427c8ac60b2cf577c1f8c1a6
    -/
def gitHashes (o : Options) (c : Collection) : List String :=
  (c.attestors.filter fun a => typeMeets o a.type gitType).map (·.commitHash.getD "")

/-- Every git attestation names the commit, and there is at least one. -/
def commitOk (o : Options) (c : Collection) : Bool :=
  match o.commit with
  | none => true
  | some k => !(gitHashes o c).isEmpty && (gitHashes o c).all fun h => lower h == lower k

/-! ## Rego context and the gate (`step.go`)
  -- cite: attestation/policy/step.go:764-1475 sha256:2ba1764f17458f33ce175c0276acfaa6e0f5dba3c959d45997f668cd52728e91
-/

/-- What Rego sees besides the attestor: input.steps (dependency name ->
    that dependency's passed collections) and input.external. -/
structure Ctx where
  steps : List (String × List Collection)
  ext   : List (String × Collection)
deriving DecidableEq, Repr

/-- The opaque Rego + AI gate of one required attestation. -/
abbrev Rego := Nat → Attestor → Ctx → Bool
/-- The opaque Rego + AI gate of an external attestation (bare predicate). -/
abbrev RegoExt := Nat → Collection → Bool

/-- gateOneContext + gateBound: exact name, commit binding, a non-empty
    requirement list, every required type present (up to `typeMeets`), and
    EVERY attestor of that type passing its gate (no last-writer-wins,
    `step.go`).
    -- cite: attestation/policy/step.go:1334-1430 sha256:f5a9af1fb1f53dc416acd77679e178c0a6868fe2a949770448821f34175762a4
    -/
def gate (rego : Rego) (o : Options) (s : Step) (ctx : Ctx) (c : Collection) : Bool :=
  c.name == s.name && commitOk o c && !s.atts.isEmpty &&
  s.atts.all fun r =>
    let as := c.attestors.filter fun a => typeMeets o a.type r.type
    !as.isEmpty && as.all fun a => rego r.gate a ctx

/-- Everything a candidate must satisfy before the gate: the search's name
    filter (`policy.go`), DSSE + the signed-subject guard
    (`verified.go`) and functionary triage.
    -- cite: attestation/policy/policy.go:1498 sha256:48fc7d8f69112af5d78747179bd96e7fba9d32bda32b7bf300bb8db09e22a94f
    -- cite: attestation/source/verified.go:555-656 sha256:e4f6400bd7c72288844b29d2f4bdfa7fec30cf1e39e3152749412527d054dd27
    -/
def authorized (h : Hardening) (p : Policy) (o : Options) (s : Step) (e : Envelope) : Bool :=
  e.payload.name == s.name && anchored o.seeds e.payload && triage h p o s e

/-! ## Subject fan-out guard (`subject_fanout.go`), opt-in
  -- cite: attestation/policy/subject_fanout.go:74-373 sha256:be241f3f34afccebd21e89bfa0011a07ce475dc407271335d5c6d27f6f5d4107
-/

/-- Admission over the functionary-AUTHORIZED set `auth`: a seed key hit by
    more than maxFanout authorized candidates is a hub unless its value is the
    bound commit (isBoundCommitDigest compares the value half); a candidate
    needs one non-hub hit. maxFanout = 0 disables. -/
def fanoutAdmit (o : Options) (auth : List Envelope) (e : Envelope) : Bool :=
  o.maxFanout == 0 ||
  (anchorHits o.seeds e.payload).any fun d =>
    decide ((auth.countP fun e' => (anchorHits o.seeds e'.payload).contains d) ≤ o.maxFanout) ||
    o.commit.any fun k => (keyValue d).map Char.toLower == lower k

/-- The collection carries every type the step requires (up to `typeMeets`).
    The gate implies it (`gate_carries`). -/
def carriesRequired (o : Options) (s : Step) (c : Collection) : Bool :=
  s.atts.all fun r => c.attestors.any fun a => typeMeets o a.type r.type

/-- The candidates the fan-out guard counts: authorized for the step AND
    carrying every type it requires. The engine applies the type half itself
    (testifysec/judge `fix/fanout-count-required-types`), so its verdict no
    longer depends on whether the source pre-filters by attestation type
    (MemorySource does, policy.go passes the step's types to Search). A
    candidate that lacks a required type can never pass the gate, so it may
    neither make a digest a hub nor be counted towards one. -/
def fanoutCounted (h : Hardening) (p : Policy) (o : Options) (s : Step) (e : Envelope) : Bool :=
  authorized h p o s e && carriesRequired o s e.payload

/-- A step's Passed set for a given Rego context. -/
def passedFor (rego : Rego) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (s : Step) (ctx : Ctx) : List Envelope :=
  let auth := E.filter (authorized h p o s)
  auth.filter fun e => fanoutAdmit o (E.filter (fanoutCounted h p o s)) e && gate rego o s ctx e.payload &&
    (!o.slsa || stepSlsaOk h p s e)

/-! ## Step results -/

/-- Step name -> collections. -/
abbrev State := List (String × List Envelope)

def State.get (st : State) (n : String) : List Envelope := (st.lookup n).getD []

/-- buildStepRegoContext (`step.go`): if every dependency has a passed
    collection, each dependency's collections; otherwise an empty map (Rego
    still runs, `step.go`). Not modelled: a passed collection carrying two
    different bodies of one type, under one spelling or several, makes the
    engine refuse verification instead (#11397, #12402); the model has one
    body per type.
    -- cite: attestation/policy/step.go:1082-1158 sha256:94abf316abc4a42aee7fe82211303b57f295b46be9963b4146cfdb0c0e6daf2c
    -- cite: attestation/policy/step.go:1142-1158 sha256:94de83660b23bf8b9078af4cbbdac98c1957350419ca77a6de8eda9e46fe18e9
    -/
def stepsCtx (s : Step) (st : State) : List (String × List Collection) :=
  if s.attestationsFrom.all fun d => !(st.get d).isEmpty then
    s.attestationsFrom.map fun d => (d, (st.get d).map (·.payload))
  else []

/-- One external assignment: the external collection each referenced external
    shows Rego (input.external). -/
abbrev Assign := List (String × Collection)

def extCtx (s : Step) (α : Assign) : List (String × Collection) :=
  s.externalFrom.filterMap fun n => (α.lookup n).map (n, ·)

/-- AS-BUILT (pre-#9860) step phase: topological order, each step's context
    read from the results accumulated so far, i.e. BEFORE pruning. The step
    loop cited below is the one #9860 turned into the round loop: its first
    round is this phase (`fix9813Loop` with `prev = none`).
    Chained reach (`chain_reach.go`, docs/design/verify-by-artifact-chain.md)
    is NOT modelled: `o.seeds` here is the hop with no chained seeds, which is
    every verify whose source cannot name producers or whose policy declares
    no artifactsFrom. A later hop searches a step with extra seeds derived
    from verified consumer materials.
    -- cite: attestation/policy/policy.go:1252-1431 sha256:d985ccd131970a719961e03a2f25e695324a5b9724ec2734fa779cacbf0045bc
    -/
def phaseAsBuilt (rego : Rego) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (α : Assign) : State :=
  p.steps.foldl (fun st s =>
    st ++ [(s.name, passedFor rego h p o E s ⟨stepsCtx s st, extCtx s α⟩)]) []

/-- FIXED step phase: every step's context read from `prev`. -/
def phaseFrom (rego : Rego) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (α : Assign) (prev : State) : State :=
  p.steps.map fun s => (s.name, passedFor rego h p o E s ⟨stepsCtx s prev, extCtx s α⟩)

/-! ## Artifact chain (`policy.go`)
  -- cite: attestation/policy/policy.go:2504-2974 sha256:0d795ad2129b84c2eb5625cd7b2d439165ae7845565de4c008579946201bd65c
-/

/-- Digest size in bytes for recognized algorithms (hashNames, `digestset.go`).
  -- cite: attestation/cryptoutil/digestset.go:47 sha256:d72c771e151f239196606ea3911048a3249181241f99e724d3631d544381cd72
-/
def algSize : String → Option Nat
  | "sha256" => some 32 | "gitoid:sha256" => some 32 | "dirHash" => some 32
  | "sha1" => some 20 | "gitoid:sha1" => some 20 | _ => none

def maxSize (a b : DigestSet) : Option Nat :=
  (a ++ b).foldl (fun m x => match algSize x.1, m with
    | some n, some k => some (max n k) | some n, none => some n | none, m => m) none

/-- DigestSet.Equal (`digestset.go`): the strongest recognized size class
    is shared and agrees, and no shared recognized algorithm disagrees.
    -- cite: attestation/cryptoutil/digestset.go:704-765 sha256:cc052e3f7c639ae035716c0fe89a492a8ac0d24bd5776d77664483784a8000d2
    -/
def dsEq (a b : DigestSet) : Bool :=
  match maxSize a b with
  | none => false
  | some m =>
    let strong := a.filter fun x => algSize x.1 == some m && (b.lookup x.1).isSome
    !strong.isEmpty && strong.all (fun x => b.lookup x.1 == some x.2) &&
    a.all fun x => (algSize x.1).isNone || (b.lookup x.1).all (· == x.2)

/-- Collection.Artifacts (`collection.go`): products override materials.
  -- cite: attestation/collection.go:379-401 sha256:5a1a8d36eaeaaaa9b87ff7eab61197813d9feaf97f192da5449860c19a895ab1
-/
def artifacts (c : Collection) : List (String × DigestSet) := c.products ++ c.materials

/-- compareArtifacts (`policy.go`): shared paths must be Equal; a
    material path the upstream never produced is SKIPPED; a non-empty material
    set needs at least one shared path.
    -- cite: attestation/policy/policy.go:2931-2974 sha256:8158138dbef9f186b5755cd96dd3b766480dac8752e26865c207a9f3c58029d0
    -/
def compareOk (mats arts : List (String × DigestSet)) : Bool :=
  let shared := mats.filter fun m => (arts.lookup m.1).isSome
  shared.all (fun m => (arts.lookup m.1).all (dsEq m.2 ·)) && (mats.isEmpty || !shared.isEmpty)

/-- One artifactsFrom edge from downstream `c` to upstream `u`
    (verifyCollectionArtifacts, `policy.go`).
    Signed read conflicts (material/v0.4, `material_conflicts.go`) are not
    modelled: a `Collection` here carries none, and on such collections the
    engine's extra conflict checks (compareEdge, checkConflictsThenRequired)
    never fire, so this is the conflict-free projection of the edge.
    Nor is a collection two of whose attestors report one path with different
    digests (Collection.ConflictingArtifacts, #12402): the engine refuses it
    as a downstream and skips it as an upstream; a model `Collection` has one
    digest per path.
    -- cite: attestation/policy/policy.go:2792-2926 sha256:b6368f94da3a78fa0dd419c8850305e0b0fc6064be29bc6c24148ee498173427
    -/
def edgeOk (o : Options) (c u : Collection) : Bool :=
  c.leavesOk && u.leavesOk && (!c.materials.isEmpty || c.inlineMaterials) &&
  compareOk c.materials (artifacts u) &&
  (!o.requireAll || (artifacts u).all fun a => (c.materials.lookup a.1).isSome)

/-- One allowedUntracked pattern against one path. -/
def sepGlob (g path : String) : Bool := sepGlobOn '/' g path.toList

/-- allowedUntrackedMatcher.matches: an empty path never matches. Paths are
    taken as already clean (path.Clean is the identity on them). -/
def untrackedAllowed (s : Step) (path : String) : Bool :=
  path != "" && s.allowedUntracked.any fun g => sepGlob g path

/-- The paths the artifact pass counts as produced upstream: every artifact
    of every upstream collection that passed its edge, across all edges
    (`covered` in verifyCollectionArtifacts). -/
def coveredPath (o : Options) (st : State) (s : Step) (c : Collection) (path : String) : Bool :=
  s.artifactsFrom.any fun d => (st.get d).any fun u =>
    edgeOk o c u.payload && ((artifacts u.payload).lookup path).isSome

/-- checkAllowedUntracked (#9815): with EnforceAllowedUntracked on, in a step
    with artifactsFrom, every material is produced upstream or matches an
    allowedUntracked glob. Off, it only logs.
    -- cite: attestation/policy/allowed_untracked.go:112-162 sha256:487f6741ce50d210ef8494fa108c13d9d2e5aaf878635ba4c8cb8cc605e3eeaa
    -/
def untrackedOk (o : Options) (st : State) (s : Step) (c : Collection) : Bool :=
  !o.enforceUntracked || s.artifactsFrom.isEmpty ||
  c.materials.all fun m => coveredPath o st s c m.1 || untrackedAllowed s m.1

/-- A collection survives when every artifactsFrom edge has SOME surviving
    upstream partner, and no material is untracked (under enforcement). -/
def keep (o : Options) (st : State) (s : Step) (e : Envelope) : Bool :=
  (s.artifactsFrom.all fun d => (st.get d).any fun u => edgeOk o e.payload u.payload) &&
  untrackedOk o st s e.payload

def stepOf (p : Policy) (n : String) : Option Step := p.steps.find? (·.name == n)

/-- One pruning pass: every step filtered against the state at the start of
    the pass. (The Go pass updates in place in name order; both iterate to
    the same greatest fixed point. See README.) -/
def prunePass (p : Policy) (o : Options) (st : State) : State :=
  st.map fun x => (x.1, match stepOf p x.1 with
    | some s => x.2.filter (keep o st s)
    | none => x.2)

def size (st : State) : Nat := (st.map (·.2.length)).sum

/-- convergeArtifactPruning (`policy.go`): fuel = total passed + 1.
  -- cite: attestation/policy/policy.go:2598-2609 sha256:8f50b83a85041e230acea69e5bb2f10c068a469528ab0c58b97588a9b2fe2d7c
-/
def pruneLoop (p : Policy) (o : Options) : Nat → State → State
  | 0, st => st
  | n + 1, st =>
    let st' := prunePass p o st
    if size st' == size st then st else pruneLoop p o n st'

def prune (p : Policy) (o : Options) (st : State) : State := pruneLoop p o (size st + 1) st

/-! ## Externals (`policy.go`)
  -- cite: attestation/policy/policy.go:2099-2373 sha256:4e7716567b547bf50f69206c611098097000cf80b9362b7c54b50469a47e6276
-/

/-- An external candidate is bound when DSSE passes... the substitution guard
    and commit binding decide "unbound" (never counted). -/
def extBound (p : Policy) (o : Options) (e : Envelope) : Bool :=
  (verifiers p e).isEmpty ||
  (anchored o.seeds e.payload &&
    (o.commit.isNone || (e.payload.isCollection && commitOk o e.payload)))

def extPassed (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (x : External) : List Envelope :=
  E.filter fun e => (!o.slsa || extSlsaOk h p x e) && e.payload.predicateType == x.predicateType && !(verifiers p e).isEmpty &&
    extBound p o e && (verifiers p e).any (fun v => x.functionaries.any fun f => fValidate h p.roots f v.cred) &&
    regoExt x.gate e.payload

def extCandidates (p : Policy) (o : Options) (E : List Envelope) (x : External) : List Envelope :=
  E.filter fun e => e.payload.predicateType == x.predicateType && extBound p o e

/-- Analyze plus the two error returns (`policy.go`): a required
    external needs a passed envelope; an optional one may be absent but not
    present-and-rejected.
    -- cite: attestation/policy/policy.go:2191-2232 sha256:48e5293f2cc102e1f9594652dfb2ae9ecdea6e7fdbe38e652c6aebe2cdc85bf9
    -/
def externalOk (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (x : External) : Bool :=
  !(extPassed regoExt h p o E x).isEmpty || (!x.required && (extCandidates p o E x).isEmpty)

/-- Every assignment of one passed candidate to each external a step reads
    (verifyStepsOverExternals, `external_assignments.go`). The 64
    assignment bound is not modelled.
    -- cite: attestation/policy/external_assignments.go:206-265 sha256:a8150d374f46dfba9fab4ba8980fc1bda40bff854f7efa7ddc7456d606913523
    -/
def assignments (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope) :
    List Assign :=
  let refd := p.externals.filter fun x => p.steps.any (·.externalFrom.contains x.name)
  refd.foldr (fun x acc =>
    match extPassed regoExt h p o E x with
    | [] => acc
    | ps => ps.flatMap fun e => acc.map ((x.name, e.payload) :: ·)) [[]]

/-! ## Static checks run before any search -/

/-- Policy.Validate (`policy.go`) plus the artifactsFrom existence check
    (`policy.go`), checkStepAbout (`decode.go`) and
    TimestampConstraint.Validate. attestationsFrom must point strictly
    EARLIER in the list, which is how the model states "acyclic, known, no
    self-reference" for a list given in topological order. Validate also
    refuses an artifactsFrom cycle now (#9860); that check is `unionAcyclic`,
    applied by `verifyShipped`, so `validate` alone is the pre-#9860 one.
    Validate first refuses a Rego module in package judge.humanrequest or
    judge.humanrequest.lib anywhere in the policy (humanrequest_section.go);
    module packages are not modelled here, so this is the model of a policy
    without one.
    -- cite: attestation/policy/policy.go:609-714 sha256:71842f246d711b7ce9a5e528f55d36dadc38b5f1348ee1c9433f9f9802d2e9b8
    -- cite: attestation/policy/policy.go:1105-1111 sha256:33c52bcceab9fb6550e56898a1dd4c8f868985b22fa8f60d39a281598806d5e7
    -- cite: attestation/policy/decode.go:178-199 sha256:6b3fad777645ed48ed51e5edbf19b101f751c85b4d37d3c15e427c0330159a7a
    -/
def validSteps : List String → List Step → Bool
  | _, [] => true
  | seen, s :: rest =>
    !seen.contains s.name && s.attestationsFrom.all seen.contains && validSteps (seen ++ [s.name]) rest

def tscValid : Option TsConstraint → Bool
  | none => true
  | some c => (c.notBefore.isSome || c.notAfter.isSome || c.maxAge.isSome) &&
      c.maxAge.all (· > 0) &&
      (match c.notBefore, c.notAfter with | some a, some b => decide (a ≤ b) | _, _ => true)

def validate (p : Policy) : Bool :=
  validSteps [] p.steps &&
  p.steps.all (fun s => s.artifactsFrom.all fun d => p.steps.any (·.name == d)) &&
  p.steps.all (fun s => s.externalFrom.all fun n => p.externals.any (·.name == n)) &&
  p.steps.all (fun s => s.about == "" || (s.about == "source" && p.v02)) &&
  p.steps.all (fun s => tscValid s.tsc)

/-- The preconditions of VerifyWithExternals before evidence: not expired
    (`policy.go`; expired means now > expires + skew), options valid
    (seeds non-empty, `policy.go`), and validation.
    -- cite: attestation/policy/policy.go:766-768 sha256:7759d749f16c04962d08059b1d7e97ad861c39ce2af3c99b30e54e280139a8a3
    -- cite: attestation/policy/policy.go:435-440 sha256:92beb6ed459be28b5782a45c9587f7216676b6c4884e7f4e05555babd9e06e63
    -/
def admissible (p : Policy) (o : Options) : Bool :=
  decide (o.now ≤ p.expires + o.skew) && !o.seeds.isEmpty && validate p

/-- Verdict over final step results (`policy.go`): every step has a
    surviving collection, every external passes, and SOMETHING was verified.
    -- cite: attestation/policy/policy.go:1013-1049 sha256:23a9935ae83a667091442b8b66e1837bcd21fc6bcd214893e7f5a71e47436881
    -/
def verdictOn (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (F : State) : Bool :=
  p.steps.all (fun s => !(F.get s.name).isEmpty) &&
  p.externals.all (externalOk regoExt h p o E) &&
  (!p.steps.isEmpty || p.externals.any fun x => !(extPassed regoExt h p o E x).isEmpty)

/-- AS-BUILT verify: some assignment's step phase, pruned, passes. -/
def verifyAsBuilt (rego : Rego) (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options)
    (E : List Envelope) : Bool :=
  admissible p o &&
  (assignments regoExt h p o E).any fun α =>
    verdictOn regoExt h p o E (prune p o (phaseAsBuilt rego h p o E α))

/-- The joint fixed-point iteration: re-gate from the survivors, prune, stop
    when the survivors repeat. Out of fuel is a failure (`none`). -/
def fixLoop (rego : Rego) (h : Hardening) (p : Policy) (o : Options) (E : List Envelope)
    (α : Assign) : Nat → State → Option State
  | 0, _ => none
  | n + 1, prev =>
    let F := prune p o (phaseFrom rego h p o E α prev)
    if F == prev then some F else fixLoop rego h p o E α n F

/-- FIXED verify (the proposed testifysec/judge#9813 semantics): start from an empty Rego
    context, then re-gate and prune until the survivors repeat. The verdict is
    taken on that joint fixed point, so every Rego
    context was read from collections that themselves survived. -/
def verifyFixed (rego : Rego) (regoExt : RegoExt) (h : Hardening) (p : Policy) (o : Options)
    (E : List Envelope) : Bool :=
  admissible p o &&
  (assignments regoExt h p o E).any fun α =>
    match fixLoop rego h p o E α o.fixFuel (prune p o (phaseFrom rego h p o E α [])) with
    | some F => verdictOn regoExt h p o E F
    | none => false

end CilockPolicy
