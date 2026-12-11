/-
  SigningTrust.RsaChains: how the RSA modulus floor decides the chains crypto/x509 returned for a verified signature.

  The code is attestation/cryptoutil/rsa_floor.go (#24608). `AdmitRSAChains` decides the RSA certificate signatures a
  successful `Certificate.Verify` checked to build its chains:

    * a link is a child certificate and the certificate that issued it; it is refused when the ISSUER's key is RSA and its
      modulus is below the floor (`admitRSALink`); any other key type is not this floor's to decide;
    * a chain is refused at its FIRST refused link (`admitRSAChain`); the root's own self-signature is never a link, because
      crypto/x509 never checks it;
    * the chains are admitted when AT LEAST ONE chain has no refused link (any one of them is a valid path to a trusted
      root); with no chain at all nothing is admitted; otherwise the refusal is the first chain's first refused link.

  The per-signature floor (`AdmitRSAVerify`) is the crypto-agility model's; this file states only how links combine. What
  it cannot see: the scheme label (PSS or PKCS1 only changes the counter and the message), the per-link verdict cache and the
  verification counters (the same link seen in two chains is decided once), and the warning log.
-/
namespace SigningTrust.RsaChains

/-- One link: a child certificate and its issuer, by identity; whether the issuer's key is RSA and its modulus size. -/
structure Link where
  child : Nat
  issuer : Nat
  rsa : Bool
  bits : Nat
  deriving DecidableEq, Repr

abbrev Chain := List Link

/-- `DefaultMinRSABits`. -/
def floorBits : Nat := 2048

/-- `admitRSALink`: refused when the issuer's key is RSA and below the floor. -/
def refuses (l : Link) : Bool := l.rsa && decide (l.bits < floorBits)

/-- `admitRSAChain`: the chain's first refused link. -/
def firstRefused (c : Chain) : Option Link := c.find? refuses

inductive Verdict
  | noChain
  | admitted
  | refused (l : Link)
  deriving DecidableEq, Repr

/-- `AdmitRSAChains`. -/
def floorVerdict : List Chain → Verdict
  | [] => .noChain
  | c :: rest =>
    if (c :: rest).any (fun x => (firstRefused x).isNone) then .admitted
    else match firstRefused c with
      | some l => .refused l
      | none => .admitted

theorem firstRefused_none_iff (c : Chain) : firstRefused c = none ↔ ∀ l ∈ c, refuses l = false := by
  simp [firstRefused, List.find?_eq_none]

/-- With no chain nothing is admitted. -/
theorem no_chain_admits_nothing : floorVerdict [] = .noChain := rfl

/-- The chains are admitted exactly when there is a chain and one of them has no refused link: any one valid path is enough. -/
theorem admitted_iff (chains : List Chain) :
    floorVerdict chains = .admitted ↔ chains ≠ [] ∧ ∃ c ∈ chains, ∀ l ∈ c, refuses l = false := by
  cases chains with
  | nil => simp [floorVerdict]
  | cons c rest =>
    constructor
    · intro h
      refine ⟨by simp, ?_⟩
      by_cases hany : ((c :: rest).any fun x => (firstRefused x).isNone) = true
      · obtain ⟨x, hx, hn⟩ := List.any_eq_true.mp hany
        exact ⟨x, hx, (firstRefused_none_iff x).mp (by simpa using hn)⟩
      · rw [floorVerdict, if_neg hany] at h
        cases hf : firstRefused c with
        | some l => simp [hf] at h
        | none => exact absurd (List.any_eq_true.mpr ⟨c, by simp, by simp [hf]⟩) hany
    · rintro ⟨_, x, hx, hall⟩
      have hany : ((c :: rest).any fun y => (firstRefused y).isNone) = true :=
        List.any_eq_true.mpr ⟨x, hx, by simpa using (firstRefused_none_iff x).mpr hall⟩
      simp [floorVerdict, hany]

/-- A refusal means every chain has a refused link, and it names a refused link of the first chain. -/
theorem refused_means_every_chain_refuses (chains : List Chain) (l : Link) (h : floorVerdict chains = .refused l) :
    (∀ c ∈ chains, ∃ x ∈ c, refuses x = true) ∧ ∃ c rest, chains = c :: rest ∧ l ∈ c ∧ refuses l = true := by
  cases chains with
  | nil => simp [floorVerdict] at h
  | cons c rest =>
    by_cases hany : ((c :: rest).any fun x => (firstRefused x).isNone) = true
    · simp [floorVerdict, hany] at h
    · simp only [floorVerdict, if_neg hany] at h
      cases hf : firstRefused c with
      | none => simp [hf] at h
      | some l' =>
        simp only [hf, Verdict.refused.injEq] at h
        subst h
        refine ⟨?_, c, rest, rfl, List.mem_of_find?_eq_some hf, List.find?_some hf⟩
        intro x hx
        cases hfx : firstRefused x with
        | some y => exact ⟨y, List.mem_of_find?_eq_some hfx, List.find?_some hfx⟩
        | none => exact absurd (List.any_eq_true.mpr ⟨x, hx, by simp [hfx]⟩) hany

/-- A key that is not RSA is never refused. -/
theorem non_rsa_never_refused (l : Link) (h : l.rsa = false) : refuses l = false := by simp [refuses, h]

/-- The floor is a floor: one bit under is refused, the floor itself is not. -/
theorem floor_boundary (c i : Nat) :
    refuses ⟨c, i, true, floorBits - 1⟩ = true ∧ refuses ⟨c, i, true, floorBits⟩ = false := by
  simp [refuses, floorBits]

/-- A chain whose links are all admitted is admitted, whatever other chains say. -/
theorem good_chain_admits (c : Chain) (rest : List Chain) (h : ∀ l ∈ c, refuses l = false) :
    floorVerdict (c :: rest) = .admitted :=
  (admitted_iff _).mpr ⟨by simp, c, by simp, h⟩

/-- The rule is not trivial: a below-floor link alone is refused, with that link; a second chain that is clean admits. -/
theorem witness :
    floorVerdict [[⟨1, 2, true, 1024⟩]] = .refused ⟨1, 2, true, 1024⟩ ∧
    floorVerdict [[⟨1, 2, true, 1024⟩], [⟨3, 4, true, 2048⟩]] = .admitted ∧
    floorVerdict [[⟨1, 2, true, 1024⟩, ⟨2, 3, true, 3072⟩], [⟨4, 5, false, 0⟩, ⟨5, 6, true, 2047⟩]] = .refused ⟨1, 2, true, 1024⟩ := by
  decide

end SigningTrust.RsaChains
