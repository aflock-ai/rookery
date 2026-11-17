/-
  NonVacuity.Hidden: a hypothesis with no witness, in a module `Audit.lean` does
  not import. The gate enumerates modules itself, so it still finds this one
  (`TestVacuityExe`); a check that only saw what an Audit file imports would not.
-/
import NonVacuity

namespace NvHidden
@[hypothesis] def H : Prop := True
end NvHidden
