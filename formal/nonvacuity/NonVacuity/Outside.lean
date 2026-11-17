/-
  NonVacuity.Outside: a hypothesis with no witness, declared in a namespace that
  is NOT under this package's name. A gate that selected declarations by name
  prefix would never look at it. The gate selects by defining module
  (`TestVacuityExe` runs it with the argv `jade` generates, no namespace given).
-/
import NonVacuity

namespace Outside
@[hypothesis] def H : Prop := True
end Outside
