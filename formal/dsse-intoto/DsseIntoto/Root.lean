/-
  DsseIntoto.Root: the project directory, fixed from the using module's own source path, so the
  staleness gate reads the same files whatever directory lake or lean was started from (#13933).
-/
import Lean

namespace DsseIntoto.Root
open Lean Elab Term

/-- `project_root%` elaborates to the absolute path of subtrees/rookery/formal/dsse-intoto: the directory two levels above the using
module's source file, which must be `DsseIntoto/<Module>.lean` directly under it. -/
elab "project_root%" : term => do
  -- Made absolute without following links: a path lean was given relative to the project directory is joined to
  -- the current directory, and a symlinked module is NOT resolved into another directory.
  let name : System.FilePath := (← getFileName)
  let cwd ← IO.currentDir
  let file : System.FilePath := if name.isAbsolute then name else cwd / name
  let some lib := file.parent
    | throwError "project_root%: {file} has no parent directory"
  unless lib.fileName == some "DsseIntoto" do
    throwError "project_root%: {file} is not a module of subtrees/rookery/formal/dsse-intoto/DsseIntoto"
  let some root := lib.parent
    | throwError "project_root%: {lib} has no parent directory"
  unless (← IO.FS.readFile (root / "lakefile.toml")).startsWith "name = \"dsse-intoto\"" do
    throwError "project_root%: {root} is not subtrees/rookery/formal/dsse-intoto"
  return mkStrLit root.toString

end DsseIntoto.Root
