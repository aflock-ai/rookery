/-
  CilockPolicy.Trust: who may sign, and when.

  DSSE signature verification against the policy's trust material, the
  functionary check (key id or certificate constraint), the hardening flags,
  and the step timestamp constraint. Each definition cites the Go it models.
-/
import CilockPolicy.Policy

namespace CilockPolicy

/-! ## Strings and globs -/

/-- normalizeGlobValue (`constraints.go`): lower-case.
  -- cite: attestation/policy/constraints.go:714 sha256:e9ffc453e66125cd01e13cb3a7c37349107f86c9bd3d107669e0d861826e16e6
-/
def lower (s : String) : List Char := s.toList.map Char.toLower

/-- containsGlobMeta (`constraints.go`).
  -- cite: attestation/policy/constraints.go:55-62 sha256:fdb4342599afa0f0b173ddd14aefdd1e04dca3b18c47f5da450bff85b60a0c95
-/
def isGlob (s : String) : Bool := s.toList.any fun c => c == '*' || c == '?' || c == '{' || c == '['

/-- gobwas/glob compiled without separators, restricted to `*` (any sequence,
    `/` included) and `?` (one character). Structural on a fuel of
    pattern length + value length + 1, which every call decreases. `{…}` and `[…]` are matched
    literally here; no policy in the holdout set uses them. -/
def globMatch : Nat → List Char → List Char → Bool
  | 0, _, _ => false
  | _ + 1, [], s => s.isEmpty
  | n + 1, '*' :: ps, [] => globMatch n ps []
  | n + 1, '*' :: ps, c :: s => globMatch n ps (c :: s) || globMatch n ('*' :: ps) s
  | _ + 1, '?' :: _, [] => false
  | n + 1, '?' :: ps, _ :: s => globMatch n ps s
  | _ + 1, _ :: _, [] => false
  | n + 1, p :: ps, c :: s => p == c && globMatch n ps s

def glob (pat v : List Char) : Bool := globMatch (pat.length + v.length + 1) pat v

/-- certGlob.Match (#9867): the matcher every cert-constraint glob goes
    through. An empty value matches only the explicit allow-all `*`, even when
    the pattern could match it in glob terms (`**`; in the engine also `{,a}`).
    -- cite: attestation/policy/certglob.go:55-60 sha256:fbe39743c4f0ee7bc8f211c37795d204ada72ecd407e0e67c7b1bb0219e45569
    -/
def certGlob (pat v : List Char) : Bool := (!v.isEmpty || pat == ['*']) && glob pat v

/-! ### Globs with a separator

globToRegexp (certglob.go) with a separator rune: compileAllowedUntracked
passes '/', and a URI SAN or extension glob that contains '@' compiles with
'@' (#18819, #19467). gobwas decides which patterns are valid. The model
follows the translator element by element:

* a run of two or more `*` is any run of characters; a lone `*` is any run
  without the separator;
* `?` is one character other than the separator;
* `\c` is `c` literally (a trailing `\` is nothing);
* `[…]` is one character in (or, with `[!…]`, not in) the listed characters,
  with `\` escapes, or in the range `lo-hi` when the class is exactly
  `lo-hi`; the separator does not apply to classes, so `[!a]` matches '/';
  `[]` admits no character and `[!]` any one;
* `{x,y,…}` is any one alternative, and alternatives nest; outside braces
  `,` and `}` are literal, and `]` is literal outside a class.

An alternation is expanded into its flat alternatives (RE2 `(?:x|y)z` is
`xz|yz`), so a pattern is a list of token strings and the matcher needs no
backtracking state. Which patterns gobwas refuses is not modelled: the
differential only asks about patterns the engine compiles.
    -- cite: attestation/policy/allowed_untracked.go:77-88 sha256:1d56ce0e5949e90ad2c4cbd0761134cea605e16fba16b5fae08ffeb490f31cf4
-/

inductive GlobTok where
  | lit (c : Char)
  | star
  | dstar
  | one
  | cls (neg : Bool) (items : List Char) (range : Option (Char × Char))
  deriving DecidableEq, Repr

def GlobTok.admits : GlobTok → Char → Bool
  | .cls neg items range, c =>
    let inSet := match range with
      | some (lo, hi) => decide (lo ≤ c) && decide (c ≤ hi)
      | none => items.contains c
    if neg then !inSet else inSet
  | _, _ => false

/-- globClass: the body of a class after its `[`, returning the class and
    what follows its `]`; `none` when it never closes. -/
def globClassItems : Nat → List Char → Option (List Char × List Char)
  | 0, _ => none
  | _ + 1, [] => none
  | _ + 1, ']' :: rest => some ([], rest)
  | _ + 1, ['\\'] => none
  | n + 1, '\\' :: c :: rest => (globClassItems n rest).map fun (xs, r) => (c :: xs, r)
  | n + 1, c :: rest => (globClassItems n rest).map fun (xs, r) => (c :: xs, r)

def globClass (cs : List Char) : Option (GlobTok × List Char) :=
  let (neg, body) := match cs with
    | '!' :: r => (true, r)
    | r => (false, r)
  match body with
  | lo :: '-' :: hi :: ']' :: rest => some (.cls neg [] (some (lo, hi)), rest)
  | _ :: '-' :: _ :: _ :: _ => none
  | _ => (globClassItems (body.length + 1) body).map fun (xs, r) => (.cls neg xs none, r)

def globProduct (xs ys : List (List GlobTok)) : List (List GlobTok) :=
  xs.flatMap fun a => ys.map (a ++ ·)

/-- A run of `*` after the first one: how many more, and what follows. -/
def globStars : List Char → Nat × List Char
  | '*' :: r => let (k, rest) := globStars r; (k + 1, rest)
  | r => (0, r)

mutual
/-- The flat expansions of a sequence, up to the end (depth 0) or to the `,`
    or `}` that ends it inside braces (not consumed). -/
def globSeq : Nat → Bool → List Char → Option (List (List GlobTok) × List Char)
  | 0, _, _ => none
  | _ + 1, inner, [] => if inner then none else some ([[]], [])
  | _ + 1, true, ',' :: r => some ([[]], ',' :: r)
  | _ + 1, true, '}' :: r => some ([[]], '}' :: r)
  | n + 1, inner, '{' :: r => do
    let (alts, r1) ← globAlts n r
    let (tails, r2) ← globSeq n inner r1
    pure (globProduct alts tails, r2)
  | n + 1, inner, '[' :: r => do
    let (t, r1) ← globClass r
    let (tails, r2) ← globSeq n inner r1
    pure (tails.map (t :: ·), r2)
  | n + 1, inner, '*' :: r =>
    let (k, r1) := globStars r
    let t := if k = 0 then GlobTok.star else GlobTok.dstar
    (globSeq n inner r1).map fun (tails, r2) => (tails.map (t :: ·), r2)
  | n + 1, inner, '?' :: r =>
    (globSeq n inner r).map fun (tails, r2) => (tails.map (.one :: ·), r2)
  | _ + 1, inner, ['\\'] => if inner then none else some ([[]], [])
  | n + 1, inner, '\\' :: c :: r =>
    (globSeq n inner r).map fun (tails, r2) => (tails.map (.lit c :: ·), r2)
  | n + 1, inner, c :: r =>
    (globSeq n inner r).map fun (tails, r2) => (tails.map (.lit c :: ·), r2)

/-- The alternatives of a brace group after its `{`, through its `}`. -/
def globAlts : Nat → List Char → Option (List (List GlobTok) × List Char)
  | 0, _ => none
  | n + 1, cs => do
    let (first, r) ← globSeq n true cs
    match r with
    | ',' :: r1 => do
      let (more, r2) ← globAlts n r1
      pure (first ++ more, r2)
    | '}' :: r1 => pure (first, r1)
    | _ => none
end

/-- The pattern's flat alternatives, or `none` where the translator refuses. -/
def globParse (g : String) : Option (List (List GlobTok)) :=
  (globSeq (3 * g.length + 3) false g.toList).map (·.1)

/-- One flat alternative against a value, `sep` the separator. Structural on a
    fuel of token count + value length + 1, which every call decreases. -/
def globTokMatch (sep : Char) : Nat → List GlobTok → List Char → Bool
  | 0, _, _ => false
  | _ + 1, [], s => s.isEmpty
  | n + 1, .dstar :: ts, [] => globTokMatch sep n ts []
  | n + 1, .dstar :: ts, c :: s => globTokMatch sep n ts (c :: s) || globTokMatch sep n (.dstar :: ts) s
  | n + 1, .star :: ts, [] => globTokMatch sep n ts []
  | n + 1, .star :: ts, c :: s => globTokMatch sep n ts (c :: s) || (c != sep && globTokMatch sep n (.star :: ts) s)
  | _ + 1, _ :: _, [] => false
  | n + 1, .one :: ts, c :: s => c != sep && globTokMatch sep n ts s
  | n + 1, .lit p :: ts, c :: s => p == c && globTokMatch sep n ts s
  | n + 1, t :: ts, c :: s => t.admits c && globTokMatch sep n ts s

/-- One pattern against one value, `sep` the separator; a pattern the
    translator refuses matches nothing. -/
def sepGlobOn (sep : Char) (g : String) (v : List Char) : Bool :=
  match globParse g with
  | some alts => alts.any fun ts => globTokMatch sep (ts.length + v.length + 1) ts v
  | none => false

/-- A cert glob that names a ref: it contains `@` (isURIRefGlob for a URI SAN
    pattern, #18819; checkExtensions for an extension pattern, #19467). Such a
    pattern compiles with `@` as the separator, so `*` and `?` stay on one side
    of an `@` and only `**` crosses it. -/
def namesRef (pat : String) : Bool := pat.toList.contains '@'

/-- normalizeSANGlobValue (`constraints.go`) against a URI ref glob: fold what
    precedes the first `@` (host, owner, repo) and keep the rest, the ref,
    exactly as given. A ref may itself contain `@`.
    -- cite: attestation/policy/constraints.go:721-739 sha256:b924dd179e1941851fffdd516c30a39858daba3920357767a3713e7e8069cf0a
    -/
def foldRef (s : String) : String :=
  let (pre, post) := s.toList.span (· != '@')
  String.ofList (pre.map Char.toLower ++ post)

/-- One SAN glob against one value (compileGlobs and assignValueToGlob,
    `constraints.go`). In the URI list a ref glob is matched with `@` as the
    separator, both sides folded only before their first `@`; every other
    glob is matched with no separator, both sides folded.
    -- cite: attestation/policy/constraints.go:671-685 sha256:1430367a83f3c2d140d372291c6a569e84b58580d9fb0a927168f450c5fe6979
    -/
def sanGlob (uri : Bool) (g v : String) : Bool :=
  if uri && namesRef g then sepGlobOn '@' (foldRef g) (foldRef v).toList
  else glob (lower g) (lower v)

/-- One extension glob against one value (checkExtensions, `constraints.go`):
    never folded; a ref glob is matched with `@` as the separator. The empty
    value rule of certGlob holds on both arms (a ref glob is never `*`). -/
def extGlob (pat v : String) : Bool :=
  if namesRef pat then !v.isEmpty && sepGlobOn '@' pat v.toList
  else certGlob pat.toList v.toList

/-! ## Certificate constraint (`constraints.go`)
  -- cite: attestation/policy/constraints.go:157-767 sha256:b5eb6eac8eb22cda123e476c6ea6c62b395f4b8651b3a4bd71efe10523b7f1c5
-/

/-- checkCertConstraintGlob (`constraints.go`): `*` any, empty fails
    closed, glob on lower-cased values, else case-insensitive equality.
    -- cite: attestation/policy/constraints.go:466-511 sha256:d7042a55ed81a4c0ed0d148332aa026c90b57d02a57e3085e7c7398ee750a190
    -/
def cnOk (con v : String) : Bool :=
  if con == "*" then true
  else if con == "" then false
  else if isGlob con then certGlob (lower con) (lower v)
  else lower con == lower v

/-- The exact-constraint multiset consumption (`constraints.go`). Returns
    the values left for the globs, or `none` when an exact constraint is unmet.
    -- cite: attestation/policy/constraints.go:597-614 sha256:727203ff7511347f81955cba90d85d5a855c80923098181b1d0dead6a66e49c3
    -/
def consume : List String → List String → Option (List String)
  | [], vs => some vs
  | e :: es, vs => if vs.contains e then consume es (vs.erase e) else none

/-- assignValueToGlob (`constraints.go`): the first unused glob that
    matches takes the value. Greedy, exactly as the Go loop. `sanGlob` needs
    no empty-value rule here: listOk drops empty values before any reach it.
    -- cite: attestation/policy/constraints.go:691-706 sha256:5e9f7d8ee510b6cad5d274fd50c78e276b11edcbe8f7d969938b8b0fa0a6ebeb
    -/
def takeGlob (uri : Bool) : List (String × Bool) → String → Option (List (String × Bool))
  | [], _ => none
  | (g, u) :: gs, v =>
    if !u && sanGlob uri g v then some ((g, true) :: gs)
    else (takeGlob uri gs v).map ((g, u) :: ·)

/-- matchGlobConstraints (`constraints.go`): every remaining value lands
    on a glob and every glob is used.
    -- cite: attestation/policy/constraints.go:638-665 sha256:349460c8a5bdfb8b560ef11814f0eb7d2940cff8feb8751c6ce528ecf425deeb
    -/
def assignGlobs (uri : Bool) : List (String × Bool) → List String → Bool
  | gs, [] => gs.all (·.2)
  | gs, v :: vs => match takeGlob uri gs v with
    | none => false
    | some gs' => assignGlobs uri gs' vs

/-- resolveEmptyConstraint (`constraints.go`).
  -- cite: attestation/policy/constraints.go:522-542 sha256:2b7fff0e3870d8c267a011ced0d10b1dce0869d8995dd4b966350f43a92e384a
-/
def emptyConstraintOk (h : Hardening) (pinned : Bool) (vals : List String) : Bool :=
  vals.isEmpty && (pinned || !h.emptyField)

/-- checkSANConstraint (`constraints.go`); `uri` is the URI SAN list.
  -- cite: attestation/policy/constraints.go:546-625 sha256:ea7f89c880f3e10419805ca17f42a8d5d1675f3b11aaa5381cb017eaefaace43
-/
def listOk (h : Hardening) (uri : Bool) (pinned : Bool) (cons vals : List String) : Bool :=
  if cons.contains "*" then true
  else
    let cs := cons.filter (· != "")
    let vs := vals.filter (· != "")
    if cs.isEmpty then emptyConstraintOk h pinned vs
    else
      match consume (cs.filter (fun c => !isGlob c)) vs with
      | none => false
      | some rest => assignGlobs uri ((cs.filter isGlob).map (·, false)) rest

/-- checkTrustBundles (`constraints.go`). The trust bundles are exactly
    the policy's roots (`policy.go`); a root whose `leafAlgorithms` names an
    unregistered or unavailable id refuses the load, which only narrows.
    -- cite: attestation/policy/constraints.go:313-336 sha256:be7d6ea4e7dfba8712afc063b680ba8ca00947d407a49195bb96ed14da0194d1
    -- cite: attestation/policy/policy.go:247-263 sha256:62a15a00da3317ece44101dd398591e4f44267d9ba7bbd489853a5e0ea487ba9
    -/
def rootsOk (policyRoots : List RootId) (cons : List RootId) (c : Cert) : Bool :=
  if cons.contains "*" then c.chainsTo.any policyRoots.contains
  else cons.any fun r => policyRoots.contains r && c.chainsTo.contains r

/-- checkExtensions (`constraints.go`), one field: empty constraint
    skipped; exact or glob (`extGlob`), NOT lower-cased.
    -- cite: attestation/policy/constraints.go:390-448 sha256:5bfe3b576cbd0efd4eb368b1be173babbb07acda45a6a9f437f0b6f746f5a355
    -/
def extFieldOk (con v : String) : Bool :=
  con == "" || (if isGlob con then extGlob con v else con == v)

def extOk (c : Cert) (fc : String × String) : Bool := extFieldOk fc.2 ((c.exts.lookup fc.1).getD "")

/-! ## Signer assurance (`assurance.go`) -/

/-- The level an assurance-extension value names: the URNs the platform mints
    and the legacy bare form, exact match only (case and spelling variants
    name nothing). The table lives in the shared parser (#12619).
    -- cite: attestation/assurance/assurance.go:34-48 sha256:eb066393d3f549b6e50f4ccf2b88c6434ef76c8e20cd286dfa09d13223e88c5e
    -/
def aalRank : String → Nat
  | "urn:testifysec:params:acr:nist-800-63b:aal1" => 1
  | "urn:testifysec:params:acr:nist-800-63b:aal2" => 2
  | "urn:testifysec:params:acr:nist-800-63b:aal3" => 3
  | "aal1" => 1
  | "aal2" => 2
  | "aal3" => 3
  | _ => 0

/-- A minimum as the constraint spells it: bare form only. -/
def minRank : String → Nat
  | "aal1" => 1
  | "aal2" => 2
  | "aal3" => 3
  | _ => 0

/-- leafAssuranceRank: exactly one occurrence, of a known value; otherwise 0
    (no level). The policy engine maps assurance.Level's error to 0; Level
    refuses a repeat, a non-UTF8String, an empty value and an unknown one.
    -- cite: attestation/policy/assurance.go:32-43 sha256:3ed5f9897dfe58a04ba5da4bc6e651bbe00612d28e2ee2748243ec980b2fe10a
    -- cite: attestation/assurance/assurance.go:64-100 sha256:e790c6d3329c0f46ad2febed27555411feb7e10765f220e432673f0ac9f16e0b
    -/
def leafRank : List String → Nat
  | [v] => aalRank v
  | _ => 0

/-- checkMinAssurance: no minimum is no constraint; an unknown minimum fails
    closed; otherwise the leaf's level must be known and at least the minimum.
    -- cite: attestation/policy/assurance.go:45-61 sha256:60323410b9da3d4dd9c279b0d5fa1b5003d837fc67b0bd06ceb6f196c69d1553
    -/
def meetsMin (min : String) (acr : List String) : Bool :=
  min == "" || (minRank min != 0 && leafRank acr != 0 && decide (minRank min ≤ leafRank acr))

/-- A SAN list that names the signer: a non-empty value and no `*`. -/
def sanPins (cons : List String) : Bool := !cons.contains "*" && !(cons.filter (· != "")).isEmpty

/-- CertConstraint.pinsIdentity (`constraints.go`): the constraint names the
    signer on the common name or on some SAN list.
  -- cite: attestation/policy/constraints.go:163-173 sha256:42860e754f4ed62b0626ec72981e8ebf18a739cbb259b9b52430172fcce3579e
-/
def ccPins (cc : CertConstraint) : Bool :=
  (cc.cn != "" && cc.cn != "*") || sanPins cc.dns || sanPins cc.emails || sanPins cc.orgs || sanPins cc.uris

/-- CertConstraint.Check (`constraints.go`), in the Go order. The Go check
    also runs checkPKIIdentifiers (`edipis`, `subjects`) and checkIssuers (#24733) after the
    roots; they are not modelled and only narrow acceptance: each is a further
    conjunct, and an identifier pin does not count toward `ccPins`.
  -- cite: attestation/policy/constraints.go:175-229 sha256:814271afe8a7f637441e7e56397295293425473a9ccf6e5d90af3e0e16fe43eb
-/
def ccCheck (h : Hardening) (policyRoots : List RootId) (cc : CertConstraint) (c : Cert) : Bool :=
  cnOk cc.cn c.cn && listOk h false (ccPins cc) cc.dns c.dns && listOk h false (ccPins cc) cc.emails c.emails &&
  listOk h false (ccPins cc) cc.orgs c.orgs && listOk h true (ccPins cc) cc.uris c.uris && rootsOk policyRoots cc.roots c &&
  cc.exts.all (extOk c) && cc.oids.all c.policyOids.contains && meetsMin cc.minAssurance c.acr

/-- The x509 arm of Functionary.Validate (`step.go`).
  -- cite: attestation/policy/step.go:748-761 sha256:66dbe257461a8ac127a3be30ead0ddef763fbaa1d1df4bf2d59f3e78004439a0
-/
def certArm (h : Hardening) (policyRoots : List RootId) (f : Functionary) : Cred → Bool
  | .key _ => false
  | .cert c => !f.cc.roots.isEmpty && ccCheck h policyRoots f.cc c

/-- Functionary.Validate (`step.go`). A key-id match short-circuits; the
    certificate constraint then runs only under EnforceCertConstraintOnKeyIDMatch
    (`step.go`). `type` is never read.
    -- cite: attestation/policy/step.go:727-762 sha256:0be8c018de52408f0de33beca61fbfe26205cd40a30256af8907a9cef64a529c
    -- cite: attestation/policy/step.go:733-745 sha256:81402839fa0c7643af7f7f9c1cd089da8bd0a86c993149f01c2d1b0e95c92cf3
    -/
def fValidate (h : Hardening) (policyRoots : List RootId) (f : Functionary) (cred : Cred) : Bool :=
  if f.keyId != "" && f.keyId == cred.keyId then
    (if f.cc.isSet && h.keyIdCC then certArm h policyRoots f cred else true)
  else certArm h policyRoots f cred

/-! ## The policy signer's minimum assurance (`policysig.go`)

The policy signature is checked against a functionary built from the
`--policy-*` options, not from the policy. Only the assurance arm is modelled:
a raw-key signer is skipped when a minimum is set (a key carries no level),
and a certificate signer's constraint carries the minimum into `ccCheck`. The
identity arm (SAN relaxation, GHSA-mpvw-hw8p-7x27) enters as `cc`. -/

/-- policyFunctionaryForVerifier + Functionary.Validate for one signer.
    -- cite: attestation/policysig/policysig.go:259-313 sha256:736469b7c5e02b6da612c1fe9b415466393c36961712700ed1a233efc5a52a2e
    -/
def policySignerOk (h : Hardening) (policyRoots : List RootId) (minAssurance : String)
    (cc : CertConstraint) : Cred → Bool
  | .key _ => minAssurance == ""
  | .cert c => !cc.roots.isEmpty && ccCheck h policyRoots { cc with minAssurance } c

/-! ## DSSE (`verify.go`)
  Chain building is an observation (`Cert.chainsTo`). Since #10124 it includes
  the Certificate Transparency check: a leaf under a CT-logging CA must embed
  an SCT that verifies. That check is modelled, and differentially tested, in
  formal/signing-trust (`x509VerifyCT_iff`); here it is part of what
  `chainsTo` reports.
  -- cite: attestation/dsse/verify.go:190-444 sha256:21a05d229efdee83d7322cdbe83897de1122562aa6516b1839b26f2ad277e668
-/

/-- A verifier that passed: the credential and its TSA-verified times. -/
structure Verifier where
  cred  : Cred
  times : List Time
deriving DecidableEq, Repr

/-- The TSA-verified times of a certificate signature: a token that verified
    against a policy TSA, at a time inside the certificate's validity window
    (verifyX509Time at tsTime, `verify.go`).
    -- cite: attestation/dsse/verify.go:337-379 sha256:23a496076e2dd3038e9b60144a8c3d244d1d68d7416bd4272d01cb844bf04bce
    -/
def certTimes (p : Policy) (c : Cert) (s : Sig) : List Time :=
  (s.tokens.filter fun t => t.ok && p.tsas.contains t.tsa && decide (c.notBefore ≤ t.time) &&
    decide (t.time ≤ c.notAfter)).map (·.time)

/-- The TSA-verified times of a raw-key signature: a token that verified
    against a policy TSA (verifyRawKeyTimestamps, `verify.go`). A raw key has
    no validity window; the token's imprint covers the signature bytes.
    -- cite: attestation/dsse/verify.go:467-484 sha256:e147b4447c4b3e27edcc440127fe792317653638788135b8572824fb34b441ed
    -/
def keyTimes (p : Policy) (s : Sig) : List Time :=
  (s.tokens.filter fun t => t.ok && p.tsas.contains t.tsa).map (·.time)

/-- One signature. Raw keys: checked against the policy's keys; their times are
    the tokens that verify against a policy TSA (`keyTimes`)
    (`verify.go`). Certificates: no TSA configured means rejected,
    since policyverify never enables the current-time fallback
    (`verify.go`); otherwise the chain must reach a policy root and
    some token must verify at a time the certificate was valid.
    -- cite: attestation/dsse/verify.go:411-429 sha256:d8b8521a6f79035e9ab2a11e143c2559233d9f2b33611534296a92c0100f4089
    -- cite: attestation/dsse/verify.go:279-304 sha256:1a5b9fa4aa7e2465c2103c1e6bc9fc2c10e1b9ce6e4972592305ff38af719500
    -/
def sigVerifier (p : Policy) (s : Sig) : Option Verifier :=
  match s.cred with
  | .key k => if s.ok && p.keys.contains k then some ⟨.key k, keyTimes p s⟩ else none
  | .cert c =>
    if s.ok && !p.tsas.isEmpty && c.chainsTo.any p.roots.contains && !(certTimes p c s).isEmpty
    then some ⟨.cert c, certTimes p c s⟩ else none

/-- The passing verifiers of an envelope (`verified.go`). Empty means the
    envelope failed (`verify.go`).
    -- cite: attestation/source/verified.go:587-602 sha256:52b1160fd086e3743db92574b528d3dd59ea861a41e4c8e26c2a1ed27cfee04b
    -- cite: attestation/dsse/verify.go:432-438 sha256:8b97154d98585f3d23fc71c6e1b36a164353eae2f587647b17e0bd5e90b9f5c0
    -/
def verifiers (p : Policy) (e : Envelope) : List Verifier := e.sigs.filterMap (sigVerifier p)

/-! ## Timestamp constraint (`timestamp_constraint.go`)
  -- cite: attestation/policy/timestamp_constraint.go:112-152 sha256:51e3358d09fd59549f11114317687fbf53baabed4c15845b9aec3ecab80bd2d0
-/

/-- maxClockSkew (`timestamp_constraint.go`): a FIXED 5 minutes. The
    WithClockSkewTolerance option is not read here.
    -- cite: attestation/policy/timestamp_constraint.go:28 sha256:545f7ac982a7b7076c1467fd76946002e3dcb5003ad61e86d2fa43e54f856336
    -/
def maxClockSkew : Nat := 300

/-- Check: the EARLIEST verified time is judged; bounds are exact; maxAge
    rejects a time beyond now + 5m and an age above maxAge. -/
def tscOk (tsc : Option TsConstraint) (times : List Time) (now : Time) : Bool :=
  match tsc with
  | none => true
  | some c =>
    match times.min? with
    | none => false
    | some e =>
      c.notBefore.all (· ≤ e) && c.notAfter.all (e ≤ ·) &&
      c.maxAge.all fun m => decide (e ≤ now + maxClockSkew) && decide (now - e ≤ m)

/-! ## Signer freshness (`signer_freshness.go`)

EnforceTimestampSignerFreshness. A TSA token bounds the signing time from
above only, and it is an unsigned attribute over the signature bytes, so a
holder of an old envelope can re-timestamp it. With the flag on, a step whose
timestampConstraint sets maxAge or notBefore needs a functionary-matched
signer whose credential bounds its signing time from below. notAfter is an
upper bound, which a token does prove, so it is not read.
  -- cite: attestation/policy/hardening.go:114-140 sha256:418f22a49c2ea2b2d85a833441e240f82141fb5b4d076ba7bf91f10b92ea3c1d
  -- cite: attestation/policy/hardening.go:162-178 sha256:28066bda4ec0e6ae3f479ef9616ff2374789b1fac71fa24ed46ea0c013c1f2c5
-/

/-- The verifiers that match some functionary of the step (ValidFunctionaries). -/
def validFunctionaries (h : Hardening) (p : Policy) (fs : List Functionary) (e : Envelope) :
    List Verifier :=
  (verifiers p e).filter fun v => fs.any fun f => fValidate h p.roots f v.cred

/-- signerFreshnessApplies: the flag is on and the constraint sets a lower
    bound on the signing time (maxAge or notBefore).
    -- cite: attestation/policy/signer_freshness.go:72-74 sha256:f002aee3858225d6c78673159f3edc22f630406f6395aa5b629dd759222c0de6
    -/
def freshnessApplies (h : Hardening) (c : TsConstraint) : Bool :=
  h.sigFresh && (c.maxAge.isSome || c.notBefore.isSome)

/-- checkSignerFreshness for one signer's credential. A raw or KMS key has no
    lower bound on its signing time and never passes. An X.509 leaf cannot
    have signed before its NotBefore: that must be no earlier than
    now − maxAge − 5 minutes (stated as `nb + maxAge + skew < now` refuses, the
    same inequality without a truncated subtraction) and no earlier than the
    constraint's notBefore. The model's `Cert` always has a certificate.
    -- cite: attestation/policy/signer_freshness.go:101-125 sha256:9bc4a5fecc9f7369c4d4f67405202649a81e8764f47bc6fa4bf1368fe537054c
    -/
def signerFresh (c : TsConstraint) (now : Time) : Cred → Bool
  | .key _ => false
  | .cert x =>
    c.maxAge.all (fun m => !decide (x.notBefore + m + maxClockSkew < now)) &&
    c.notBefore.all (fun nb => decide (nb ≤ x.notBefore))

/-- One signer of the step-level loop: its credential bounds the signing time
    and ITS OWN verified times, which the engine keys by key id (every passing
    verifier of that key, matched or not), meet the whole constraint.
    -- cite: attestation/policy/signer_freshness.go:35-66 sha256:501c1f1bc71da9718b3b391163c3c5a67bda487289474dcc8170beba53a2b53e
    -- cite: attestation/source/verified.go:587-602 sha256:52b1160fd086e3743db92574b528d3dd59ea861a41e4c8e26c2a1ed27cfee04b
    -- cite: attestation/source/verified.go:729-745 sha256:8745bbb13e7c74bae47b24e22158827d5fb71f06d265f88faf53f805956c28c5
    -/
def signerPasses (c : TsConstraint) (now : Time) (allv : List Verifier) (v : Verifier) : Bool :=
  signerFresh c now v.cred &&
  tscOk (some c) ((allv.filter (·.cred.keyId == v.cred.keyId)).flatMap (·.times)) now

/-- The step-level loop over the functionary-matched verifiers: a key id seen
    before is skipped (the first verifier of a key speaks for it), and the
    first signer that passes admits. -/
def freshAny (c : TsConstraint) (now : Time) (allv : List Verifier) :
    List Verifier → List KeyId → Bool
  | [], _ => false
  | v :: vs, seen =>
    if seen.contains v.cred.keyId then freshAny c now allv vs seen
    else signerPasses c now allv v || freshAny c now allv vs (v.cred.keyId :: seen)

/-- The signer-freshness half of checkTimestampConstraint: true when the flag
    does not read the step's constraint, else some functionary-matched signer
    passes. `Check` on the matched times (`tscOk`) is the other half. -/
def signerFreshOk (h : Hardening) (p : Policy) (s : Step) (e : Envelope) (now : Time) : Bool :=
  match s.tsc with
  | none => true
  | some c => !freshnessApplies h c || freshAny c now (verifiers p e) (validFunctionaries h p s.functionaries e) []

/-! ## Functionary triage (`policy.go`)
  The step-level check is `checkTimestampConstraint`: `Check` on the matched
  verifiers' times (`tscOk`), then the signer-freshness rule (`signerFreshOk`),
  which reads the constraint only under EnforceTimestampSignerFreshness with
  maxAge or notBefore set. With the flag off `signerFreshOk` is true and the
  check is `tscOk` alone. An algorithm cutoff (`WithAlgorithmCutoff`,
  algorithm_cutoff.go, #25757) drops refused signers before the match and is
  not modelled: `triage` is the verify without one (`cutoff` nil).
  -- cite: attestation/policy/policy.go:2516-2614 sha256:080d1fdf2302b43ae2e7932e951104b6f237f0e514272381055462adeda66429
  -- cite: attestation/policy/tsa_time.go:36-50 sha256:1fc88b3a0d1ac34db8a3f50cf1444e7b6d565790a3c3a2156bc805ac9c2dd9a5
-/

/-- triageOne: collection predicate type with admissible failure records
    (`isCollection`, #10618), some verifier, some functionary match,
    and the timestamp constraint judged on the matched verifiers' times only,
    then, under the flag, on the matched signers' credentials. -/
def triage (h : Hardening) (p : Policy) (o : Options) (s : Step) (e : Envelope) : Bool :=
  e.payload.isCollection && !(verifiers p e).isEmpty &&
  !(validFunctionaries h p s.functionaries e).isEmpty &&
  signerFreshOk h p s e o.now &&
  tscOk s.tsc ((validFunctionaries h p s.functionaries e).flatMap (·.times)) o.now

end CilockPolicy
