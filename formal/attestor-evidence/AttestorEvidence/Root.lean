/-
  AttestorEvidence.Root: the project directory, fixed from the using module's own source path, so the
  staleness gate reads the same files whatever directory lake or lean was started from (#13933).
-/
import Lean

namespace AttestorEvidence.Root
open Lean Elab Term

/-- `project_root%` elaborates to the absolute path of formal/attestor-evidence. -/
elab "project_root%" : term => do
  let name : System.FilePath := (← getFileName)
  let cwd ← IO.currentDir
  let file : System.FilePath := if name.isAbsolute then name else cwd / name
  let some lib := file.parent
    | throwError "project_root%: {file} has no parent directory"
  unless lib.fileName == some "AttestorEvidence" do
    throwError "project_root%: {file} is not a module of formal/attestor-evidence/AttestorEvidence"
  let some root := lib.parent
    | throwError "project_root%: {lib} has no parent directory"
  unless (← IO.FS.readFile (root / "lakefile.toml")).startsWith "name = \"attestor_evidence\"" do
    throwError "project_root%: {root} is not formal/attestor-evidence"
  return mkStrLit root.toString

end AttestorEvidence.Root
