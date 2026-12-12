/-
  PolicyExceptions.Pusher: steps that apply only to, or never to, one push
  signer (policy predicate v0.5: `appliesTo.pusher` and `unlessPusher`).

  Written for judge docs/design/planned/policy-pusher-scoped-steps.md (Cole,
  2026-12-11). It sits on top of `evaluate` in `Model.lean` and changes
  nothing there: the pusher condition removes steps before `evaluate` runs,
  exactly as the Go engine removes them before any evidence is read
  (attestation/policy/pusher_scope.go, `pusherScoped`).

  The push signer is an input: the verified subject of the push certificate,
  carried by the change. `none` is a verify given no change, or a change with
  no pusher. It is never read from the attestations, which are what a pusher
  can write; `select` below does not take them.

  What it does not model: externals (the Go engine removes a conditional
  external the same way and the reference rule keeps readers and what they
  read together), the reference rule itself, and the shape of a pusher value.
  A step declaring both conditions cannot be written here; the Go engine
  refuses one (`pusher-condition-conflict`).
-/

import PolicyExceptions.Model

namespace PolicyExceptions.Pusher

open PolicyExceptions

/-- A step's pusher condition. -/
inductive Cond where
  | any                 -- no condition
  | only (id : Nat)     -- appliesTo.pusher
  | unless (id : Nat)   -- unlessPusher
  deriving DecidableEq, Repr

/-- Exact match, nothing else. -/
def admits : Cond → Nat → Bool
  | .any, _ => true
  | .only i, p => p == i
  | .unless i, p => p != i

/-- Pusher conditions, by step name. -/
abbrev Conds := Nat → Cond

def declares (c : Conds) (pol : Policy) : Bool :=
  pol.steps.any fun st => c st.name != .any

/-- The policy with the steps this pusher does not take removed. -/
def select (c : Conds) (pol : Policy) (p : Nat) : Policy :=
  { pol with steps := pol.steps.filter fun st => admits (c st.name) p }

inductive PVerdict where
  | refusedNoPusher
  | verdict (v : Verdict)
  deriving DecidableEq, Repr

def evaluateP (c : Conds) (x : Ctx) (pusher : Option Nat) (a : Atts) : PVerdict :=
  if declares c x.policy then
    match pusher with
    | none => .refusedNoPusher
    | some p => .verdict (evaluate { x with policy := select c x.policy p } a)
  else .verdict (evaluate x a)

/-! ## Older policies are unchanged -/

/-- A policy with no pusher condition evaluates exactly as `evaluate` does,
whoever pushed, and whether or not the pusher is known. -/
theorem no_condition_unchanged (c : Conds) (x : Ctx) (pusher : Option Nat) (a : Atts)
    (h : ∀ st ∈ x.policy.steps, c st.name = .any) :
    evaluateP c x pusher a = .verdict (evaluate x a) := by
  have hd : declares c x.policy = false := by
    unfold declares
    rw [Bool.eq_false_iff]
    intro hc
    simp only [List.any_eq_true, bne_iff_ne, ne_eq] at hc
    obtain ⟨st, hst, hne⟩ := hc
    exact hne (h st hst)
  unfold evaluateP
  rw [hd]
  rfl

/-! ## Fail closed -/

/-- A policy with a pusher condition and no pusher is refused. -/
theorem missing_pusher_refused (c : Conds) (x : Ctx) (a : Atts)
    (h : declares c x.policy = true) :
    evaluateP c x none a = .refusedNoPusher := by
  unfold evaluateP
  rw [h]
  rfl

/-! ## Which steps a pusher takes -/

theorem mem_select (c : Conds) (pol : Policy) (p : Nat) (st : Step) :
    st ∈ (select c pol p).steps ↔ st ∈ pol.steps ∧ admits (c st.name) p = true := by
  unfold select
  simp only [List.mem_filter]

/-- `unlessPusher i` removes the step for `i` and for no one else. -/
theorem unless_removes_only_that_pusher (c : Conds) (pol : Policy) (st : Step) (i p : Nat)
    (h : c st.name = .unless i) :
    st ∈ (select c pol p).steps ↔ st ∈ pol.steps ∧ p ≠ i := by
  rw [mem_select, h]
  simp [admits]

/-- `appliesTo.pusher i` keeps the step for `i` and for no one else. -/
theorem only_keeps_only_that_pusher (c : Conds) (pol : Policy) (st : Step) (i p : Nat)
    (h : c st.name = .only i) :
    st ∈ (select c pol p).steps ↔ st ∈ pol.steps ∧ p = i := by
  rw [mem_select, h]
  simp [admits]

/-- The steps a pusher takes depend on the policy, its conditions and the
pusher alone: two evaluations with different attestations select the same
policy. What the pusher can write never chooses its own steps. -/
theorem selection_ignores_attestations (c : Conds) (x : Ctx) (p : Nat) (a a' : Atts) :
    evaluateP c x (some p) a = (if declares c x.policy
      then .verdict (evaluate { x with policy := select c x.policy p } a) else .verdict (evaluate x a)) ∧
    evaluateP c x (some p) a' = (if declares c x.policy
      then .verdict (evaluate { x with policy := select c x.policy p } a') else .verdict (evaluate x a')) := by
  constructor <;> (unfold evaluateP; cases declares c x.policy <;> rfl)

/-! ## Soundness of allow -/

/-- Allow under a pusher: every step that pusher takes and that is required is
satisfied or validly waived. Removing steps never changes what `required`,
`satisfied` and `waived` say about the steps that stay. -/
theorem allow_sound_for_pusher (c : Conds) (x : Ctx) (p : Nat) (a : Atts)
    (h : evaluateP c x (some p) a = .verdict .allow) :
    ∀ st ∈ x.policy.steps, admits (c st.name) p = true → required x a st = true →
      satisfied x a st = true ∨ waived x a st = true := by
  intro st hst hadm hreq
  unfold evaluateP at h
  cases hd : declares c x.policy
  · rw [hd] at h
    simp only [Bool.false_eq_true, ↓reduceIte, PVerdict.verdict.injEq] at h
    exact allow_sound x a h st hst hreq
  · rw [hd] at h
    simp only [↓reduceIte, PVerdict.verdict.injEq] at h
    have := allow_sound { x with policy := select c x.policy p } a h st ((mem_select c x.policy p st).2 ⟨hst, hadm⟩)
    exact this hreq

/-! ## No pusher passes on nothing -/

/-- The authoring rule (`pusher-steps-vacuous`): every pusher takes at least
one step with no class condition. -/
@[hypothesis] def nonVacuous (c : Conds) (pol : Policy) : Prop :=
  ∀ p, ∃ st ∈ pol.steps, st.cls = none ∧ admits (c st.name) p = true

/-- Under the rule, an allow for any pusher rests on a step that pusher took,
required whatever the change touched, and satisfied or validly waived. -/
theorem allow_rests_on_a_step (c : Conds) (x : Ctx) (p : Nat) (a : Atts)
    (hv : nonVacuous c x.policy)
    (h : evaluateP c x (some p) a = .verdict .allow) :
    ∃ st ∈ x.policy.steps, st.cls = none ∧ admits (c st.name) p = true ∧
      (satisfied x a st = true ∨ waived x a st = true) := by
  obtain ⟨st, hst, hcls, hadm⟩ := hv p
  refine ⟨st, hst, hcls, hadm, allow_sound_for_pusher c x p a h st hst hadm ?_⟩
  unfold required
  rw [hcls]

/-! ## Worked example: a builder's fix-up and an ordinary push -/

section examples

private def reviewer : Signer := ⟨1, .person⟩
private def builder : Signer := ⟨9, .machine⟩
private def lane : Signer := ⟨7, .machine⟩
private def k : Key := ⟨100, 200, 300⟩

/-- Step 20: a review, by a person. Step 21: the ring, by the lane. Step 22:
the fix-up step, by the builder. -/
private def fixPol : Policy :=
  { steps := [⟨20, [reviewer], none, none⟩, ⟨21, [lane], none, none⟩, ⟨22, [builder], none, none⟩]
    requesters := fun _ => [] }

/-- Review and ring: unless the builder pushed. Fix-up: only when it did. -/
private def conds : Conds := fun n => if n = 22 then .only 9 else if n = 20 ∨ n = 21 then .unless 9 else .any

private def fixCtx : Ctx := ⟨fixPol, [], .complete [], 50, ⟨k, [100], 9, 2⟩⟩

-- the builder's fix-up passes on its own step, with no review and no ring
example : evaluateP conds fixCtx (some 9) ⟨[⟨22, builder, k⟩], [], []⟩ = .verdict .allow := by decide
-- the builder without its step: refused
example : evaluateP conds fixCtx (some 9) ⟨[], [], []⟩ = .verdict (.refusedMissing [22]) := by decide
-- the lane pushing the same evidence the builder would: the review holds it, the ring is missing
example : evaluateP conds fixCtx (some 7) ⟨[⟨22, builder, k⟩], [], []⟩ = .verdict (.refusedMissing [21]) := by decide
-- the lane with ring and review passes, and the builder's step is not asked of it
example : evaluateP conds fixCtx (some 7) ⟨[⟨20, reviewer, k⟩, ⟨21, lane, k⟩], [], []⟩ = .verdict .allow := by decide
-- the lane with the ring only: held for the review
example : evaluateP conds fixCtx (some 7) ⟨[⟨21, lane, k⟩], [], []⟩ = .verdict (.held [20]) := by decide
-- no pusher: refused, whatever the evidence
example : evaluateP conds fixCtx none ⟨[⟨20, reviewer, k⟩, ⟨21, lane, k⟩, ⟨22, builder, k⟩], [], []⟩
    = .refusedNoPusher := by decide

/-- The example's conditions satisfy the authoring rule, so
`allow_rests_on_a_step` is about a policy that exists. -/
@[witness PolicyExceptions.Pusher.nonVacuous]
theorem nonVacuous_fixPol : nonVacuous conds fixPol := by
  intro p
  by_cases hp : p = 9
  · exact ⟨⟨22, [builder], none, none⟩, by simp [fixPol], rfl, by simp [conds, admits, hp]⟩
  · exact ⟨⟨21, [lane], none, none⟩, by simp [fixPol], rfl, by simp [conds, admits, hp]⟩

end examples

end PolicyExceptions.Pusher
