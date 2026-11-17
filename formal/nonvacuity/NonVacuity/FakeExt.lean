/-
  NonVacuity.FakeExt: witnesses declared in THIS module for hypotheses defined
  elsewhere (`NonVacuity.ExtHyp`). Selecting declarations by defining module and
  then validating only the hypotheses defined here would never look at them. The
  gate validates every witness defined in scope against its target, wherever the
  target lives, and refuses a target that is not a hypothesis at all. Run over
  this module alone, both must fail (`TestVacuityExe`).
-/
import NonVacuity.ExtHyp

namespace NvFake
@[witness NvExt.H] theorem fake_inhabited : True := trivial
@[witness NvExt.Plain] theorem plain_inhabited : NvExt.Plain := trivial
end NvFake
