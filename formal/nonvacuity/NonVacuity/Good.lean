/-
  NonVacuity.Good: every valid witness shape, in a module of its own so the
  executable can be run over it alone and must pass (`TestVacuityExe`):
  a same-line doc comment, one theorem witnessing two predicates, a negated
  hypothesis witnessed by its negation, a witness under an existential next to
  other facts, a `Prop` structure, and a data-carrying bundle via `Nonempty`.
-/
import NonVacuity

open Lean

namespace NvGood
/-- doc -/ @[hypothesis] def H (n : Nat) : Prop := n = 0
@[witness H] theorem h_inhabited : H 0 := rfl
/-- doc -/ @[hypothesis] def G (n : Nat) : Prop := n = 0
/-- one theorem may witness two predicates -/
@[witness H G] theorem hg_inhabited : H 0 ∧ G 0 := ⟨rfl, rfl⟩
/-- a negated hypothesis is witnessed by its negation -/
@[hypothesis negated] def Collide (n : Nat) : Prop := n = 1
@[witness Collide] theorem c_inhabited : ¬ Collide 2 ∧ 1 + 1 = 2 :=
  ⟨fun h => by simp [Collide] at h, rfl⟩
/-- a witness may sit under an existential, next to other facts -/
@[hypothesis] def E (n : Nat) : Prop := n = 0
@[witness E] theorem e_inhabited : ∃ n, E n ∧ n + 1 = 1 := ⟨0, rfl, rfl⟩
@[conclusion] structure Bundle (n : Nat) : Prop where
  ok : n = 0
@[hypothesis] structure Pack (n : Nat) : Prop where
  ok : n = 0
@[witness Pack] theorem pack_inhabited : Pack 0 := ⟨rfl⟩
/-- a bundle of data and facts (like `Assumptions`) is witnessed by `Nonempty` -/
@[hypothesis] structure Env (n : Nat) where
  ok : n = 0
@[witness Env] theorem env_inhabited : ∃ n, Nonempty (Env n) ∧ n = 0 := ⟨0, ⟨⟨rfl⟩⟩, rfl⟩
end NvGood
#nonvacuity NvGood
