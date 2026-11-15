/-
  CilockPolicy.SignerFreshness: what EnforceTimestampSignerFreshness buys.

  A TSA token bounds the signing time from above, and it is an unsigned
  attribute over the signature bytes: a holder of an old envelope can drop its
  token, get a fresh one from a TSA the policy trusts, and meet `maxAge` or
  `notBefore` with old evidence. With the flag on, the step's signer must also
  bound its signing time from below, by its credential (`signerFresh`,
  Trust.lean). The definitions are in Trust.lean beside the code they cite;
  this file states and proves the consequences, and pins them by trace.

  What is NOT claimed: the certificate is unsigned envelope data too, so a CA
  that re-issues certificates over one key lets a newer certificate ride on an
  old signature. NotBefore bounds the signing time only for keyless signing
  (one key per signature); the model takes the certificate as presented.
-/
import CilockPolicy.NonVacuity
import CilockPolicy.LinkingOptions

namespace CilockPolicy.SignerFreshness
open CilockPolicy CilockPolicy.Fixtures CilockPolicy.TrustCounterexamples

/-! ## What a passing step needs -/

theorem freshAny_exists {c : TsConstraint} {now : Time} {allv : List Verifier} :
    ∀ {vs : List Verifier} {seen : List KeyId}, freshAny c now allv vs seen = true →
      ∃ v ∈ vs, signerPasses c now allv v = true
  | [], _, h => by simp [freshAny] at h
  | v :: vs, seen, h => by
    unfold freshAny at h
    split at h
    · obtain ⟨w, hw, hp⟩ := freshAny_exists h
      exact ⟨w, List.mem_cons_of_mem _ hw, hp⟩
    · rcases Bool.or_eq_true_iff.mp h with hv | hr
      · exact ⟨v, List.mem_cons_self .., hv⟩
      · obtain ⟨w, hw, hp⟩ := freshAny_exists hr
        exact ⟨w, List.mem_cons_of_mem _ hw, hp⟩

/-- With the flag on and a lower bound set, a step that triages has a
    functionary-matched signer that bounds its signing time from below: a
    certificate (never a key) whose NotBefore is at least now − maxAge − 5
    minutes and at least the constraint's notBefore, and whose own verified
    times meet the whole constraint. -/
theorem triage_needs_fresh_cert {h : Hardening} {p : Policy} {o : Options} {s : Step} {e : Envelope}
    {c : TsConstraint} (hflag : h.sigFresh = true) (hc : s.tsc = some c)
    (hlb : c.maxAge.isSome = true ∨ c.notBefore.isSome = true)
    (ht : triage h p o s e = true) :
    ∃ v ∈ validFunctionaries h p s.functionaries e, ∃ x, v.cred = .cert x ∧
      (∀ m, c.maxAge = some m → ¬ (x.notBefore + m + maxClockSkew < o.now)) ∧
      (∀ nb, c.notBefore = some nb → nb ≤ x.notBefore) ∧
      tscOk (some c) (((verifiers p e).filter (·.cred.keyId == v.cred.keyId)).flatMap (·.times)) o.now = true := by
  simp only [triage, Bool.and_eq_true] at ht
  have hf := ht.1.2
  simp only [signerFreshOk, hc, freshnessApplies, hflag, Bool.true_and, Bool.or_eq_true,
    Bool.not_eq_true'] at hf
  have hlb' : (c.maxAge.isSome || c.notBefore.isSome) = true := by simpa using hlb
  rcases hf with hf | hf
  · rw [hlb'] at hf; cases hf
  obtain ⟨v, hv, hp⟩ := freshAny_exists hf
  simp only [signerPasses, Bool.and_eq_true] at hp
  refine ⟨v, hv, ?_⟩
  cases hcred : v.cred with
  | key k => rw [hcred] at hp; simp [signerFresh] at hp
  | cert x =>
    rw [hcred] at hp
    refine ⟨x, rfl, ?_, ?_, hp.2⟩
    · intro m hm
      have := hp.1; simp only [signerFresh, hm, Bool.and_eq_true, Option.all_some, Bool.not_eq_true',
        decide_eq_false_iff_not] at this
      exact this.1
    · intro nb hnb
      have := hp.1; simp only [signerFresh, hnb, Bool.and_eq_true, Option.all_some,
        decide_eq_true_eq] at this
      exact this.2

/-! ## Re-timestamp defence -/

/-- With the flag on and a `maxAge`, an envelope whose every functionary-matched
    signer holds a certificate that became valid before now − maxAge − 5
    minutes fails the step, whatever TSA tokens it carries. The tokens appear
    nowhere in the hypotheses: they decide `tscOk`, and the refusal does not
    read them. (A matched raw key signer is refused too, so the hypothesis
    names only the certificates.) -/
theorem retimestamp_refused {h : Hardening} {p : Policy} {o : Options} {s : Step} {e : Envelope}
    {c : TsConstraint} {m : Nat} (hflag : h.sigFresh = true) (hc : s.tsc = some c)
    (hm : c.maxAge = some m)
    (hstale : ∀ v ∈ validFunctionaries h p s.functionaries e, ∀ x, v.cred = .cert x →
      x.notBefore + m + maxClockSkew < o.now) :
    triage h p o s e = false := by
  cases ht : triage h p o s e
  · rfl
  · exfalso
    obtain ⟨v, hv, x, hx, hage, _⟩ :=
      triage_needs_fresh_cert hflag hc (Or.inl (by simp [hm])) ht
    exact hage m hm (hstale v hv x hx)

/-- The same, for a certificate whose whole validity window ended before the
    bound (the stale-certificate reading of "valid only before"). A
    certificate that is still valid is refused too, if it became valid before
    the bound: `retimestamp_refused` needs only the NotBefore. -/
theorem retimestamp_refused_expired {h : Hardening} {p : Policy} {o : Options} {s : Step} {e : Envelope}
    {c : TsConstraint} {m : Nat} (hflag : h.sigFresh = true) (hc : s.tsc = some c)
    (hm : c.maxAge = some m)
    (hold : ∀ v ∈ validFunctionaries h p s.functionaries e, ∀ x, v.cred = .cert x →
      x.notBefore ≤ x.notAfter ∧ x.notAfter + m + maxClockSkew < o.now) :
    triage h p o s e = false :=
  retimestamp_refused hflag hc hm fun v hv x hx => by
    obtain ⟨h1, h2⟩ := hold v hv x hx
    exact Nat.lt_of_le_of_lt (Nat.add_le_add_right (Nat.add_le_add_right h1 m) maxClockSkew) h2

/-- The notBefore bound read the same way: every matched certificate became
    valid before the policy's notBefore, so a fresh token cannot save it. -/
theorem retimestamp_refused_notBefore {h : Hardening} {p : Policy} {o : Options} {s : Step} {e : Envelope}
    {c : TsConstraint} {nb : Time} (hflag : h.sigFresh = true) (hc : s.tsc = some c)
    (hnb : c.notBefore = some nb)
    (hstale : ∀ v ∈ validFunctionaries h p s.functionaries e, ∀ x, v.cred = .cert x → x.notBefore < nb) :
    triage h p o s e = false := by
  cases ht : triage h p o s e
  · rfl
  · exfalso
    obtain ⟨v, hv, x, hx, _, hn, _⟩ :=
      triage_needs_fresh_cert hflag hc (Or.inr (by simp [hnb])) ht
    exact Nat.lt_irrefl _ (Nat.lt_of_le_of_lt (hn nb hnb) (hstale v hv x hx))

/-! ## Raw-key refusal -/

/-- With the flag on and `maxAge` or `notBefore` set, a step that triages has
    a matched certificate signer. A raw or KMS key (`Cred.key`: the model does
    not tell the two apart, and the engine treats every verifier that is not an
    X.509 verifier the same way) never satisfies either bound. -/
theorem raw_key_refused {h : Hardening} {p : Policy} {o : Options} {s : Step} {e : Envelope}
    {c : TsConstraint} (hflag : h.sigFresh = true) (hc : s.tsc = some c)
    (hlb : c.maxAge.isSome = true ∨ c.notBefore.isSome = true)
    (hraw : ∀ v ∈ validFunctionaries h p s.functionaries e, ∃ k, v.cred = .key k) :
    triage h p o s e = false := by
  cases ht : triage h p o s e
  · rfl
  · exfalso
    obtain ⟨v, hv, x, hx, _⟩ := triage_needs_fresh_cert hflag hc hlb ht
    obtain ⟨k, hk⟩ := hraw v hv
    rw [hx] at hk; cases hk

/-! ## Monotonicity -/

/-- The functionaries a step matches do not depend on the freshness flag. -/
theorem validFunctionaries_sigFresh (h : Hardening) (b : Bool) (p : Policy) (fs : List Functionary)
    (e : Envelope) : validFunctionaries { h with sigFresh := b } p fs e = validFunctionaries h p fs e := rfl

/-- The flag only refuses at triage: what passes with it on passes with it off. -/
theorem sigFresh_triage_mono (h : Hardening) (p : Policy) (o : Options) (s : Step) (e : Envelope)
    (hok : triage { h with sigFresh := true } p o s e = true) :
    triage { h with sigFresh := false } p o s e = true := by
  simp only [triage, signerFreshOk, Bool.and_eq_true, validFunctionaries_sigFresh] at hok ⊢
  refine ⟨⟨?_, ?_⟩, hok.2⟩
  · exact hok.1.1
  · cases s.tsc with
    | none => rfl
    | some c => simp [freshnessApplies]

/-- Verdict level: turning EnforceTimestampSignerFreshness on never turns a
    FAIL into a PASS, for the shapes whose verdict is monotone in each step's
    candidate set (no attestationsFrom, no externalFrom, no fan-out; a
    timestamp constraint is allowed, which `hardening_monotone` forbids). -/
theorem sigFresh_monotone {rego : Rego} {regoExt : RegoExt} {h : Hardening} {p : Policy} {o : Options}
    {E : List Envelope} (hm : MonotoneTs p o)
    (hpass : verifyAsBuilt rego regoExt { h with sigFresh := true } p o E = true) :
    verifyAsBuilt rego regoExt { h with sigFresh := false } p o E = true :=
  verifyAsBuilt_mono_of (g := { h with sigFresh := false }) (h := { h with sigFresh := true })
    ⟨id, fun h' => h', fun h' => h', fun h' => by cases h'⟩ hm
    (fun s _ e he => sigFresh_triage_mono h p o s e he) hpass

/-! ## Non-vacuity: the flag changes a verdict, and a keyless signer passes -/

/-- The flag on: EnforcedHardening leaves it off (`Hardening.enforce`). -/
def hOn : Hardening := { Hardening.enforce with sigFresh := true }

def fclock : Time := 10000

/-- A step trusting `fB` with `maxAge` one hour. -/
def freshStep : Step :=
  { name := "build", functionaries := [fB], atts := [⟨attT, 0⟩], tsc := some { maxAge := some 3600 } }

def freshPol : Policy :=
  { expires := 100000, roots := ["fulcio"], tsas := ["tsa"], keys := ["k"], steps := [freshStep] }

def freshOpts : Options := { now := fclock, seeds := [seedD] }

/-- A certificate that became valid at 100 and stays valid past the clock,
    stamped by the policy TSA at 9995: the re-timestamp attack. The token is
    inside the window and five seconds old, so `maxAge` alone admits it. -/
def oldCert : Cert := { certB with notBefore := 100, notAfter := 20000 }
def restamped : Envelope := env "old" (coll "build") [⟨.cert oldCert, true, [⟨"tsa", true, 9995⟩]⟩]

/-- A Fulcio-style certificate: issued at 9990, valid ten minutes. -/
def keylessCert : Cert := { certB with notBefore := 9990, notAfter := 10590 }
def keyless : Envelope := env "new" (coll "build") [⟨.cert keylessCert, true, [⟨"tsa", true, 9995⟩]⟩]

/-- A raw key signature, stamped just now. -/
def rawEnv : Envelope := env "raw" (coll "build") [⟨.key "k", true, [⟨"tsa", true, 9995⟩]⟩]

def rawStep : Step := { freshStep with functionaries := [fK] }
def rawPol : Policy := { freshPol with steps := [rawStep] }

/-- The flag on refuses the re-stamped old certificate; off, it passes. -/
theorem restamp_flag_decides :
    verifyFixed rego regoExt Hardening.enforce freshPol freshOpts [restamped] = true ∧
    verifyFixed rego regoExt hOn freshPol freshOpts [restamped] = false := by
  decide +kernel

/-- A certificate issued inside the window passes with the flag on. -/
theorem keyless_passes_flagged :
    verifyFixed rego regoExt hOn freshPol freshOpts [keyless] = true := by
  decide +kernel

/-- A raw key passes `maxAge` without the flag and is refused with it. -/
theorem raw_key_flag_decides :
    verifyFixed rego regoExt Hardening.enforce rawPol freshOpts [rawEnv] = true ∧
    verifyFixed rego regoExt hOn rawPol freshOpts [rawEnv] = false := by
  decide +kernel

/-- The re-timestamp defence applies to the concrete case, not to a hypothesis
    that could be empty: the one matched signer of `restamped` is `oldCert`,
    which became valid before now − maxAge − 5 minutes, so
    `retimestamp_refused` gives the refusal. -/
theorem restamp_refused_by_theorem :
    triage hOn freshPol freshOpts freshStep restamped = false := by
  have hv : (validFunctionaries hOn freshPol freshStep.functionaries restamped).map (·.cred) =
      [Cred.cert oldCert] := by decide +kernel
  refine retimestamp_refused (c := { maxAge := some 3600 }) (m := 3600) rfl rfl rfl ?_
  intro v hv' x hx
  have hmem : v.cred ∈ [Cred.cert oldCert] := hv ▸ List.mem_map_of_mem hv'
  rw [hx] at hmem
  have : x = oldCert := by simpa using hmem
  subst this
  decide +kernel

/-- The boundary is exact: a NotBefore at now − maxAge − 5 minutes passes, one
    second earlier is refused. -/
theorem skew_boundary :
    signerFresh { maxAge := some 3600 } fclock (.cert { oldCert with notBefore := 6100 }) = true ∧
    signerFresh { maxAge := some 3600 } fclock (.cert { oldCert with notBefore := 6099 }) = false := by
  decide +kernel

end CilockPolicy.SignerFreshness
