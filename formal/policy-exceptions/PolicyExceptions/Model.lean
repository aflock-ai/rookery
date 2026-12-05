/-
  PolicyExceptions: how a policy exception and a policy addition change
  what a policy evaluation says about one change.

  Written for the policy additions and exceptions design (Cole, 2026-12-05;
  judge docs/design/planned/policy-additions-and-exceptions.md). The logic
  lives in the policy language; Pushgate only collects attestations. This file
  states the evaluation the design needs from the engine and proves the
  properties the design relies on. No axiom, no `sorry`. Lean core only.

  What it models:
    - steps with functionaries (a signer is a person or a machine; the kind is
      read from the verified certificate, never claimed by the signer),
    - `appliesTo` classes (attestation/policy/applies_to.go): a step with
      a class is required only when the change touches that class,
    - the class scope from watchpoints, and the rule that an incomplete
      observation applies every class the map names,
    - `policy-addition/v0.1`: adds classes for one change (only adds),
    - `policy-exception/v0.1`: waives one step for one change, only where the policy
      declares a waiver, signed by a functionary the policy names, bound to
      (head, tree, base), expiring, with a TTL cap the policy sets,
    - the verdict: allow, held (waiting for a person), refused.

  What it does not model: signatures and certificates (a signer's kind is an
  input), the Rego inside a step, time-stamp authorities, the push ledger, the
  lander's own rules (LR-5, LR-6), watchpoint edit rights (HUMAN or SHARED),
  and git ancestry (the lineage is an input list).
-/

import NonVacuity

namespace PolicyExceptions

inductive Kind where
  | person
  | machine
  deriving DecidableEq, Repr

/-- A signer as the verifier read it from the certificate. -/
structure Signer where
  id : Nat
  kind : Kind
  deriving DecidableEq, Repr

/-- What an exception is bound to: the head commit, its tree and its base. -/
structure Key where
  head : Nat
  tree : Nat
  base : Nat
  deriving DecidableEq, Repr

/-- The change under evaluation, as Pushgate observed it. -/
structure Change where
  key : Key
  lineage : List Nat     -- commits in base..head, head included
  pusher : Nat           -- agent id of the signer of the push metadata
  pusherOwner : Nat      -- the person who owns that agent
  deriving Repr

/-- The waiver a policy declares on a step. Absent means not waivable. -/
structure Waiver where
  functionaries : List Signer
  maxTtl : Nat           -- an exception may not outlive signedAt + maxTtl
  separate : Bool        -- the pusher's owner may not sign
  deriving Repr

structure Step where
  name : Nat
  functionaries : List Signer
  cls : Option Nat       -- appliesTo class; none = always required
  waiver : Option Waiver
  deriving Repr

inductive Requester where
  | self_                -- the agent that pushed this change
  | named (f : Signer)
  deriving DecidableEq, Repr

structure Policy where
  steps : List Step
  requesters : Nat → List Requester   -- who may add class k to a change

/-- Paths the observation lists, or the honest "could not". -/
inductive Observed where
  | complete (paths : List Nat)
  | incomplete

/-- Watchpoint class map: (path, class) pairs. -/
abbrev ClassMap := List (Nat × Nat)

structure Evidence where
  step : Nat
  signer : Signer
  key : Key

structure Addition where
  cls : Nat
  signer : Signer
  commit : Nat

structure Exception where
  step : Nat
  signer : Signer
  key : Key
  signedAt : Nat
  expires : Nat

structure Atts where
  evidence : List Evidence
  additions : List Addition
  exceptions : List Exception

structure Ctx where
  policy : Policy
  map : ClassMap
  obs : Observed
  now : Nat
  change : Change

/-! ## Evaluation -/

/-- Classes the change touches. An incomplete observation applies every class
the map names (applies_to.go:20-23). -/
def classesOf (m : ClassMap) : Observed → List Nat
  | .complete ps => (m.filter (fun e => ps.contains e.1)).map Prod.snd
  | .incomplete => m.map Prod.snd

def addValid (p : Policy) (c : Change) (r : Addition) : Bool :=
  c.lineage.contains r.commit &&
  (p.requesters r.cls).any fun q =>
    match q with
    | .self_ => r.signer.kind == .machine && r.signer.id == c.pusher
    | .named f => r.signer == f

/-- Classes asked for by verified policy-addition attestations. -/
def requested (p : Policy) (c : Change) (rs : List Addition) : List Nat :=
  (rs.filter (addValid p c)).map (·.cls)

def required (x : Ctx) (a : Atts) (st : Step) : Bool :=
  match st.cls with
  | none => true
  | some k => (classesOf x.map x.obs).contains k ||
              (requested x.policy x.change a.additions).contains k

def satisfied (x : Ctx) (a : Atts) (st : Step) : Bool :=
  a.evidence.any fun e =>
    e.step == st.name && st.functionaries.contains e.signer && e.key == x.change.key

def exceptionValid (x : Ctx) (w : Waiver) (e : Exception) : Bool :=
  w.functionaries.contains e.signer &&
  e.key == x.change.key &&
  decide (x.now < e.expires) &&
  decide (x.now < e.signedAt + w.maxTtl) &&
  decide (e.signedAt ≤ x.now) &&
  (!w.separate || e.signer.id != x.change.pusherOwner)

def waived (x : Ctx) (a : Atts) (st : Step) : Bool :=
  match st.waiver with
  | none => false
  | some w => a.exceptions.any fun e => e.step == st.name && exceptionValid x w e

/-- Steps that are required and neither satisfied nor waived. -/
def failing (x : Ctx) (a : Atts) : List Step :=
  x.policy.steps.filter fun st =>
    required x a st && !(satisfied x a st || waived x a st)

/-- Only a person can fix it: it names functionaries and every one is a person. -/
def needsPerson (st : Step) : Bool :=
  !st.functionaries.isEmpty && st.functionaries.all fun f => f.kind == .person

def isComplete : Observed → Bool
  | .complete _ => true
  | .incomplete => false

inductive Verdict where
  | allow
  | held (steps : List Nat)            -- waiting for a person
  | refusedMissing (steps : List Nat)  -- something a machine can still supply
  | refusedIncomplete                  -- would ask a person on a guess: refuse
  deriving DecidableEq, Repr

def evaluate (x : Ctx) (a : Atts) : Verdict :=
  let f := failing x a
  if f.isEmpty then .allow
  else if f.all needsPerson then
    (if isComplete x.obs then .held (f.map (·.name)) else .refusedIncomplete)
  else .refusedMissing ((f.filter fun s => !needsPerson s).map (·.name))

/-! ## Basic facts -/

theorem evaluate_allow_iff (x : Ctx) (a : Atts) :
    evaluate x a = .allow ↔ failing x a = [] := by
  unfold evaluate
  generalize failing x a = f
  cases f with
  | nil => simp
  | cons s t =>
    simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
    by_cases hA : (s :: t).all needsPerson = true <;> by_cases hB : isComplete x.obs = true <;> simp [hA, hB]

/-- Soundness of allow: every required step is satisfied or validly waived. -/
theorem allow_sound (x : Ctx) (a : Atts) (h : evaluate x a = .allow) :
    ∀ st ∈ x.policy.steps, required x a st = true →
      satisfied x a st = true ∨ waived x a st = true := by
  intro st hst hreq
  have hf := (evaluate_allow_iff x a).1 h
  by_cases hs : satisfied x a st = true
  · exact Or.inl hs
  · by_cases hw : waived x a st = true
    · exact Or.inr hw
    · exfalso
      have hs' : satisfied x a st = false := by simpa using hs
      have hw' : waived x a st = false := by simpa using hw
      have hmem : st ∈ failing x a := by
        unfold failing
        rw [List.mem_filter]
        exact ⟨hst, by simp [hreq, hs', hw']⟩
      rw [hf] at hmem
      simp at hmem

/-! ## (1) Monotonicity: an addition never turns a non-allow into allow -/

theorem addition_monotone (x : Ctx) (a : Atts) (extra : List Addition)
    (h : evaluate x { a with additions := a.additions ++ extra } = .allow) :
    evaluate x a = .allow := by
  rw [evaluate_allow_iff] at h ⊢
  have key : ∀ st, st ∈ failing x a → st ∈ failing x { a with additions := a.additions ++ extra } := by
    intro st hst
    unfold failing at hst ⊢
    rw [List.mem_filter] at hst ⊢
    refine ⟨hst.1, ?_⟩
    have h2 := hst.2
    simp only [Bool.and_eq_true] at h2 ⊢
    refine ⟨?_, h2.2⟩
    have hr := h2.1
    unfold required at hr ⊢
    cases hc : st.cls with
    | none => rfl
    | some k =>
      rw [hc] at hr
      simp only [Bool.or_eq_true] at hr ⊢
      rcases hr with hr | hr
      · exact Or.inl hr
      · refine Or.inr ?_
        unfold requested at hr ⊢
        simp only [List.contains_eq_any_beq, List.any_eq_true, List.mem_map, List.mem_filter] at hr ⊢
        obtain ⟨y, ⟨r, ⟨hrm, hrv⟩, hry⟩, hyk⟩ := hr
        exact ⟨y, ⟨r, ⟨List.mem_append_left _ hrm, hrv⟩, hry⟩, hyk⟩
  apply List.eq_nil_iff_forall_not_mem.2
  intro st hst
  have := key st hst
  rw [h] at this
  simp at this

/-- Policy additions also leave every step's own satisfaction alone. -/
theorem addition_cannot_satisfy (x : Ctx) (a : Atts) (extra : List Addition) (st : Step) :
    satisfied x { a with additions := a.additions ++ extra } st = satisfied x a st ∧
    waived x { a with additions := a.additions ++ extra } st = waived x a st := by
  exact ⟨rfl, rfl⟩

/-! ## (2) Exception soundness -/

/-- A step with no declared waiver is never waived, whatever is signed. -/
theorem no_waiver_no_waive (x : Ctx) (a : Atts) (st : Step) (h : st.waiver = none) :
    waived x a st = false := by
  unfold waived; rw [h]

/-- If an exception changed anything for a step, a valid exception exists:
the policy declares the waiver, the signer is a functionary it names for that
step, the exception is for this change's key, it has not expired, it is
within the policy's TTL cap, it was signed no later than now (and the owner
rule holds when `separate`). -/
theorem exception_soundness (x : Ctx) (a : Atts) (st : Step)
    (h : waived x a st = true) :
    ∃ w e, st.waiver = some w ∧ e ∈ a.exceptions ∧ e.step = st.name ∧
      e.signer ∈ w.functionaries ∧ e.key = x.change.key ∧
      x.now < e.expires ∧ x.now < e.signedAt + w.maxTtl ∧ e.signedAt ≤ x.now ∧
      (w.separate = true → e.signer.id ≠ x.change.pusherOwner) := by
  unfold waived at h
  cases hw : st.waiver with
  | none => rw [hw] at h; simp at h
  | some w =>
    rw [hw] at h
    simp only [List.any_eq_true, Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨e, he, hstep, hv⟩ := h
    unfold exceptionValid at hv
    simp only [Bool.and_eq_true, decide_eq_true_eq, List.contains_eq_any_beq, List.any_eq_true,
      beq_iff_eq, Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq] at hv
    obtain ⟨⟨⟨⟨⟨⟨f, hf, hfe⟩, hk⟩, hexp⟩, httl⟩, hsigned⟩, hsep⟩ := hv
    refine ⟨w, e, rfl, he, hstep, ?_, hk, hexp, httl, hsigned, ?_⟩
    · rw [hfe]; exact hf
    · intro hs
      rcases hsep with hsep | hsep
      · rw [hs] at hsep; simp at hsep
      · exact hsep

/-- An exception for one step does not affect another step. -/
theorem exception_step_isolated (x : Ctx) (a : Atts) (st : Step) :
    waived x { a with exceptions := a.exceptions.filter (fun e => e.step == st.name) } st
      = waived x a st := by
  unfold waived
  cases st.waiver with
  | none => rfl
  | some w =>
    simp only [List.any_filter]
    congr 1
    funext e
    cases (e.step == st.name) <;> simp

/-- If no step declares a waiver, no exception can change the verdict. -/
theorem exceptions_inert_without_waivers (x : Ctx) (a : Atts)
    (h : ∀ st ∈ x.policy.steps, st.waiver = none) :
    evaluate x a = evaluate x { a with exceptions := [] } := by
  have hf : failing x a = failing x { a with exceptions := [] } := by
    unfold failing
    apply List.filter_congr
    intro st hst
    rw [no_waiver_no_waive x a st (h st hst), no_waiver_no_waive x { a with exceptions := [] } st (h st hst)]
    rfl
  unfold evaluate
  rw [hf]

/-! ## (3) Non-transfer: an exception bound to another change does nothing -/

theorem non_transfer (x : Ctx) (a : Atts)
    (h : ∀ e ∈ a.exceptions, e.key ≠ x.change.key) :
    evaluate x a = evaluate x { a with exceptions := [] } := by
  have hw : ∀ st, waived x a st = false := by
    intro st
    unfold waived
    cases st.waiver with
    | none => rfl
    | some w =>
      simp only
      rw [Bool.eq_false_iff]
      intro hc
      simp only [List.any_eq_true, Bool.and_eq_true] at hc
      obtain ⟨e, he, _, hv⟩ := hc
      unfold exceptionValid at hv
      simp only [Bool.and_eq_true, beq_iff_eq] at hv
      exact h e he hv.1.1.1.1.2
  have hf : failing x a = failing x { a with exceptions := [] } := by
    unfold failing
    apply List.filter_congr
    intro st _
    have h0 : waived x { a with exceptions := [] } st = false := by
      unfold waived; cases st.waiver <;> simp
    rw [hw st, h0]; rfl
  unfold evaluate
  rw [hf]

/-! ## (4) Held exactly when only person steps fail, and the change is known -/

theorem held_iff (x : Ctx) (a : Atts) :
    (∃ ns, evaluate x a = .held ns) ↔
      (isComplete x.obs = true ∧ failing x a ≠ [] ∧ (failing x a).all needsPerson = true) := by
  unfold evaluate
  constructor
  · rintro ⟨ns, h⟩
    by_cases h1 : (failing x a).isEmpty = true
    · simp [h1] at h
    · by_cases h2 : (failing x a).all needsPerson = true
      · by_cases h3 : isComplete x.obs = true
        · refine ⟨h3, ?_, h2⟩
          intro hc; rw [hc] at h1; simp at h1
        · simp [h1, h2, h3] at h
      · simp [h1, h2] at h
  · rintro ⟨h3, h1, h2⟩
    have h1' : (failing x a).isEmpty = false := by
      cases hh : failing x a with
      | nil => exact absurd hh h1
      | cons _ _ => rfl
    exact ⟨(failing x a).map (·.name), by simp [h1', h2, h3]⟩

/-- A person is asked about a step only if a person can fix it, and nothing a
machine can still supply is outstanding. -/
theorem held_only_person_steps (x : Ctx) (a : Atts) (ns : List Nat)
    (h : evaluate x a = .held ns) :
    ∀ st ∈ failing x a, needsPerson st = true := by
  have := (held_iff x a).1 ⟨ns, h⟩
  intro st hst
  exact List.all_eq_true.1 this.2.2 st hst

/-! ## (5) An incomplete observation never allows what a complete one refuses -/

theorem incomplete_classes_superset (m : ClassMap) (ps : List Nat) :
    ∀ k ∈ classesOf m (.complete ps), k ∈ classesOf m .incomplete := by
  intro k hk
  simp only [classesOf, List.mem_map, List.mem_filter] at hk ⊢
  obtain ⟨e, ⟨he, _⟩, hek⟩ := hk
  exact ⟨e, he, hek⟩

theorem incomplete_never_allows_more (x : Ctx) (a : Atts) (ps : List Nat)
    (h : evaluate { x with obs := .incomplete } a = .allow) :
    evaluate { x with obs := .complete ps } a = .allow := by
  rw [evaluate_allow_iff] at h ⊢
  apply List.eq_nil_iff_forall_not_mem.2
  intro st hst
  unfold failing at hst
  rw [List.mem_filter] at hst
  have hmem : st ∈ failing { x with obs := .incomplete } a := by
    unfold failing
    rw [List.mem_filter]
    refine ⟨hst.1, ?_⟩
    have h2 := hst.2
    simp only [Bool.and_eq_true] at h2 ⊢
    refine ⟨?_, h2.2⟩
    have hr := h2.1
    unfold required at hr ⊢
    cases hc : st.cls with
    | none => rfl
    | some k =>
      rw [hc] at hr
      simp only [Bool.or_eq_true, List.contains_eq_any_beq, List.any_eq_true, beq_iff_eq] at hr ⊢
      rcases hr with ⟨y, hy, hyk⟩ | hr
      · refine Or.inl ⟨y, ?_, hyk⟩
        exact incomplete_classes_superset x.map ps y hy
      · exact Or.inr hr
  rw [h] at hmem
  simp at hmem

/-- Incomplete observation never asks a person: it refuses so the agent can
supply the missing proof. -/
theorem incomplete_never_held (x : Ctx) (a : Atts) :
    ∀ ns, evaluate { x with obs := .incomplete } a ≠ .held ns := by
  intro ns h
  have := (held_iff { x with obs := .incomplete } a).1 ⟨ns, h⟩
  simp [isComplete] at this

/-! ## (6) An agent cannot approve its own work -/

/-- Policy well-formedness: every waiver names only people. -/
@[hypothesis] def waiversPersonOnly (p : Policy) : Prop :=
  ∀ st ∈ p.steps, ∀ w, st.waiver = some w → ∀ f ∈ w.functionaries, f.kind = .person

theorem machine_exception_inert (x : Ctx) (a : Atts)
    (hp : waiversPersonOnly x.policy)
    (hm : ∀ e ∈ a.exceptions, e.signer.kind = .machine) :
    evaluate x a = evaluate x { a with exceptions := [] } := by
  have hw : ∀ st ∈ x.policy.steps, waived x a st = false := by
    intro st hst
    cases hc' : waived x a st
    · rfl
    exfalso
    obtain ⟨w, e, hw, he, _, hsig, _⟩ := exception_soundness x a st hc'
    have h1 := hp st hst w hw e.signer hsig
    have h2 := hm e he
    rw [h1] at h2
    cases h2
  have hf : failing x a = failing x { a with exceptions := [] } := by
    unfold failing
    apply List.filter_congr
    intro st hst
    have h0 : waived x { a with exceptions := [] } st = false := by
      unfold waived; cases st.waiver <;> simp
    rw [hw st hst, h0]; rfl
  unfold evaluate
  rw [hf]

/-- Machine-signed evidence never satisfies a step only a person can satisfy. -/
theorem machine_evidence_cannot_satisfy_person_step (x : Ctx) (a : Atts) (st : Step)
    (hn : needsPerson st = true)
    (hm : ∀ e ∈ a.evidence, e.signer.kind = .machine) :
    satisfied x a st = false := by
  unfold satisfied
  rw [Bool.eq_false_iff]
  intro hc
  simp only [List.any_eq_true, Bool.and_eq_true, beq_iff_eq] at hc
  obtain ⟨e, he, ⟨_, hf⟩, _⟩ := hc
  unfold needsPerson at hn
  simp only [Bool.and_eq_true, List.all_eq_true, beq_iff_eq] at hn
  have h1 := hn.2 e.signer (List.contains_iff_mem.1 hf)
  have h2 := hm e he
  rw [h1] at h2
  cases h2

/-! ## (7) Added during the red-team: who may add a step, who may not -/

/-- An addition counts only for a commit of this change, and only from the
agent that pushed it or a signer the policy names for that class. Another
agent cannot put a person step on someone else's change. -/
theorem addition_scoped (p : Policy) (c : Change) (r : Addition)
    (h : addValid p c r = true) :
    r.commit ∈ c.lineage ∧
    ((r.signer.kind = .machine ∧ r.signer.id = c.pusher) ∨
      ∃ f, Requester.named f ∈ p.requesters r.cls ∧ r.signer = f) := by
  unfold addValid at h
  simp only [Bool.and_eq_true, List.contains_iff_mem, List.any_eq_true] at h
  obtain ⟨hl, q, hq, hqv⟩ := h
  refine ⟨hl, ?_⟩
  cases q with
  | self_ =>
    left
    simp only [Bool.and_eq_true, beq_iff_eq] at hqv
    exact hqv
  | named f =>
    right
    simp only [beq_iff_eq] at hqv
    exact ⟨f, hq, hqv⟩

/-- An exception is never longer than the policy's TTL cap past its signing. -/
theorem exception_ttl_capped (x : Ctx) (a : Atts) (st : Step) (h : waived x a st = true) :
    ∃ w e, st.waiver = some w ∧ e ∈ a.exceptions ∧ x.now < e.signedAt + w.maxTtl := by
  obtain ⟨w, e, hw, he, _, _, _, _, ht, _, _⟩ := exception_soundness x a st h
  exact ⟨w, e, hw, he, ht⟩

/-- Separation of duties: when a waiver says `separate`, the owner of the agent
that pushed the change cannot be the signer. -/
theorem separation_of_duties (x : Ctx) (a : Atts) (st : Step) (h : waived x a st = true) :
    ∃ w e, st.waiver = some w ∧ e ∈ a.exceptions ∧
      (w.separate = true → e.signer.id ≠ x.change.pusherOwner) := by
  obtain ⟨w, e, hw, he, _, _, _, _, _, _, hs⟩ := exception_soundness x a st h
  exact ⟨w, e, hw, he, hs⟩

/-! ## Worked examples (kernel-checked) -/

section examples

def alice : Signer := ⟨1, .person⟩          -- a person the policy names
def agentA : Signer := ⟨7, .machine⟩        -- the agent that pushed
def agentB : Signer := ⟨8, .machine⟩        -- another agent in the tenant
private def key1 : Key := ⟨100, 200, 300⟩
private def key2 : Key := ⟨101, 201, 300⟩

/-- Step 10: a person reviews, only when class 5 (deploy/**) is touched.
Step 11: tests, always, by a machine. Step 12: a person reviews, only when
class 6 ("person review requested") is in scope, which only an addition puts
there. -/
def pol : Policy :=
  { steps :=
      [ ⟨10, [alice], some 5, some ⟨[alice, ⟨2, .person⟩], 100, true⟩⟩,
        ⟨11, [agentA], none, none⟩,
        ⟨12, [alice], some 6, none⟩ ]
    requesters := fun k => if k = 5 then [] else [.self_] }

private def chg : Change := ⟨key1, [100], 7, 2⟩
private def cmap : ClassMap := [(1, 5)]
private def ctx (o : Observed) : Ctx := ⟨pol, cmap, o, 50, chg⟩
private def tests : Evidence := ⟨11, agentA, key1⟩

-- tests pass, nothing under deploy/ changed: allow
example : evaluate (ctx (.complete [9])) ⟨[tests], [], []⟩ = .allow := by decide
-- deploy/ changed, no person step satisfied: held, naming step 10
example : evaluate (ctx (.complete [1])) ⟨[tests], [], []⟩ = .held [10] := by decide
-- the same change, observation incomplete: refused, no person is asked
example : evaluate (ctx .incomplete) ⟨[tests], [], []⟩ = .refusedIncomplete := by decide
-- tests missing: refused, naming the machine step, even though a person step fails too
example : evaluate (ctx (.complete [1])) ⟨[], [], []⟩ = .refusedMissing [11] := by decide
-- a valid exception from alice releases the hold
example : evaluate (ctx (.complete [1])) ⟨[tests], [], [⟨10, alice, key1, 40, 90⟩]⟩ = .allow := by decide
-- the same exception after it expired does nothing
example : evaluate { ctx (.complete [1]) with now := 90 } ⟨[tests], [], [⟨10, alice, key1, 40, 90⟩]⟩
    = .held [10] := by decide
-- an exception bound to another head does nothing
example : evaluate (ctx (.complete [1])) ⟨[tests], [], [⟨10, alice, key2, 40, 90⟩]⟩ = .held [10] := by decide
-- an exception with a TTL longer than the policy cap (100) does nothing once past signedAt+100
example : evaluate { ctx (.complete [1]) with now := 150 }
    ⟨[tests], [], [⟨10, alice, key1, 40, 9999⟩]⟩ = .held [10] := by decide
-- the pusher asks for a person review (class 6): the person step now holds the change
example : evaluate (ctx (.complete [9])) ⟨[tests], [⟨6, agentA, 100⟩], []⟩ = .held [12] := by decide
-- the same request from another agent is ignored: still allow
example : evaluate (ctx (.complete [9])) ⟨[tests], [⟨6, agentB, 100⟩], []⟩ = .allow := by decide
-- the pusher's request on a commit outside this change is ignored too
example : evaluate (ctx (.complete [9])) ⟨[tests], [⟨6, agentA, 999⟩], []⟩ = .allow := by decide
-- class 5 names no requester, so nobody can add it
example : (addValid pol chg ⟨5, agentA, 100⟩) = false := by decide
-- an exception signed after now (a clock skew or a forged time) does nothing
example : evaluate (ctx (.complete [1])) ⟨[tests], [], [⟨10, alice, key1, 60, 90⟩]⟩ = .held [10] := by decide
-- the owner of the pushing agent (person 2) cannot sign the exception when `separate`
example : evaluate (ctx (.complete [1]))
    ⟨[tests], [], [⟨10, ⟨2, .person⟩, key1, 40, 90⟩]⟩ = .held [10] := by decide

/-- The worked example's policy satisfies `waiversPersonOnly`, so
`machine_exception_inert` is about a policy that exists. -/
@[witness PolicyExceptions.waiversPersonOnly]
theorem waiversPersonOnly_pol : waiversPersonOnly pol := by
  intro st hst w hw f hf
  simp only [pol, List.mem_cons, List.not_mem_nil, or_false] at hst
  rcases hst with rfl | rfl | rfl
  · simp only [Option.some.injEq] at hw
    subst hw
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hf
    rcases hf with rfl | rfl <;> rfl
  · cases hw
  · cases hw

end examples

end PolicyExceptions
