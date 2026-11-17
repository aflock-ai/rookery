/-
  The nonvacuity gate, as an executable:

    lake exe nonvacuity [--allow-empty] -- Module [Module ...]

  It imports EVERY module named, builds the full environment, and runs
  `NonVacuity.check` over the constants DEFINED IN those modules (by defining
  module, never by name prefix: a hypothesis in `namespace Outside` of a package
  module is still the package's). The caller
  (`jade check formal`) enumerates the modules of the project's own library, so
  the check does not depend on what any one source file imports, and nothing in
  source can switch it off: no `#guard_msgs`, no omitted import, no deleted
  command.

  Exit 0: every `@[hypothesis]` has a sound closed `@[witness]`.
  On exit 0 the last line is `nonvacuity: tagged=N modules=M ok`: the caller sums N
  across all of a project's runs, so "nothing tagged anywhere" cannot hide behind
  `--allow-empty` on every run.
  Exit 1: a problem (printed, one per line).
  Exit 2: it could not run (bad arguments, a module that will not import), or the
  modules hold no `@[hypothesis]`/`@[conclusion]`/`@[witness]` at all. Every
  project the gate covers has declared that it has assumption predicates (or is
  on the exemption list), so none tagged is a stripped tag, not a pass. The one
  exception is `--allow-empty`, which `jade` passes only for the entry point of
  an executable (it defines `main`, so it runs in an environment of its own and
  may tag nothing): problems are still exit 1.
-/
import NonVacuity

open Lean NonVacuity

def usage : String :=
  "usage: nonvacuity [--allow-empty] -- Module [Module ...]"

/-- `enableInitializersExecution` is unsafe, so `main` is too. -/
unsafe def main (args : List String) : IO UInt32 := do
  let mut mods : Array Name := #[]
  let mut rest := args
  let mut inMods := false
  let mut allowEmpty := false
  while !rest.isEmpty do
    match rest with
    | "--allow-empty" :: tl =>
      unless !inMods do
        IO.eprintln usage
        return 2
      allowEmpty := true
      rest := tl
    | "--" :: tl =>
      inMods := true
      rest := tl
    | m :: tl =>
      unless inMods do
        IO.eprintln usage
        return 2
      mods := mods.push m.toName
      rest := tl
    | [] => rest := []
  if mods.isEmpty then
    IO.eprintln usage
    return 2
  initSearchPath (← findSysroot)
  enableInitializersExecution
  let env ←
    try importModules (mods.map fun m => { module := m }) {} (loadExts := true)
    catch e =>
      IO.eprintln s!"nonvacuity: cannot import: {e}"
      return 2
  let ctx : Core.Context := { fileName := "<nonvacuity>", fileMap := default }
  let ((ps, tagged), _) ← ((check mods).run' {} {}).toIO ctx { env }
  if tagged == 0 && !allowEmpty && ps.isEmpty then
    IO.eprintln s!"nonvacuity: no @[hypothesis] or @[conclusion] defined in {mods}: every covered project declares at least one, or is on the exemption list"
    return 2
  if ps.isEmpty then
    IO.println s!"nonvacuity: tagged={tagged} modules={mods.size} ok"
    return 0
  for p in ps do IO.eprintln p
  return 1

