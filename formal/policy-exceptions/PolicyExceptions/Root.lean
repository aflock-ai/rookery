/-
  PolicyExceptions.Root: the project directory, fixed from the using module's
  own source path, so the staleness gate reads the same file whatever
  directory lake or lean was started from (#13933).
-/
import Lean

namespace PolicyExceptions.Root
open Lean Elab Term

/-- `project_root%` elaborates to the absolute path of
subtrees/rookery/formal/policy-exceptions: the directory above the using
module's source file, which must be `PolicyExceptions/<Module>.lean`. -/
elab "project_root%" : term => do
  let file ← IO.FS.realPath (← getFileName)
  let some lib := file.parent
    | throwError "project_root%: {file} has no parent directory"
  unless lib.fileName == some "PolicyExceptions" do
    throwError "project_root%: {file} is not a module of formal/policy-exceptions/PolicyExceptions"
  let some root := lib.parent
    | throwError "project_root%: {lib} has no parent directory"
  unless (← IO.FS.readFile (root / "lakefile.toml")).startsWith "name = \"policy_exceptions\"" do
    throwError "project_root%: {root} is not formal/policy-exceptions"
  return mkStrLit root.toString

end PolicyExceptions.Root
