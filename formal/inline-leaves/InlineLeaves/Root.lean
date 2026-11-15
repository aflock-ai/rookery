/-
  InlineLeaves.Root: the project directory, fixed when a module is elaborated
  from that module's own source path, so the staleness gate reads the same
  files whatever directory lake or lean was started from.
-/
import Lean

namespace InlineLeaves.Root
open Lean Elab Term

/-- `project_root%` elaborates to the absolute path of formal/inline-leaves:
the directory two levels above the module's source file (InlineLeaves/X.lean).
It refuses to elaborate unless that directory holds this project's lakefile,
so a wrong anchor is a build error, never a silently wrong path. -/
elab "project_root%" : term => do
  let file ← IO.FS.realPath (← getFileName)
  let some dir := file.parent >>= (·.parent)
    | throwError "project_root%: cannot place {file}"
  let lakefile := dir / "lakefile.toml"
  unless ← lakefile.pathExists do
    throwError "project_root%: {lakefile} does not exist"
  unless (← IO.FS.readFile lakefile).startsWith "name = \"inline-leaves\"" do
    throwError "project_root%: {lakefile} is not the inline-leaves lakefile"
  return mkStrLit dir.toString

end InlineLeaves.Root
