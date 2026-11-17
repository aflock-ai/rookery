/-
  NonVacuity.ExtHyp: stands for a DEPENDENCY's assumption predicate: a tagged
  hypothesis with a good witness, plus an untagged definition. `FakeExt` imports
  it and registers witnesses for both, as a package built on a dependency would.
  Run alone, this module must pass (`TestVacuityExe`).
-/
import NonVacuity

namespace NvExt
@[hypothesis] def H : Prop := True
@[witness H] theorem h_inhabited : H := trivial
/-- an ordinary definition, never tagged -/
def Plain : Prop := True
end NvExt
