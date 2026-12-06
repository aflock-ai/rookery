/- Staleness gate (#13969): `lake build` runs the check below. It reads no
   environment, so no switch can skip it into a cached pass. -/
import PolicyExceptions.Vectors

#eval PolicyExceptions.Vectors.staleGate (project_root% / "vectors" / "policy-exceptions.json")
