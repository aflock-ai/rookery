/- Staleness gate (#13969): `lake build` runs the check below. It reads no
   environment, so no switch can skip it into a cached pass. -/
import AttestorEvidence.VectorsJson
import AttestorEvidence.Root

#eval show IO Unit from do
  let path : System.FilePath := project_root% / "vectors" / "attestor-evidence.json"
  let committed ← IO.FS.readFile path
  unless committed == AttestorEvidence.Json.vectorsText do
    throw <| IO.userError s!"{path} is stale; regenerate: lake exe attestor-evidence-eval > {path}"
