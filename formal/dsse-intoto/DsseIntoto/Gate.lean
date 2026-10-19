/- Staleness gate (#13969): `lake build` runs the check below. It reads no
   environment, so no switch can skip it into a cached pass. -/
import DsseIntoto.Vectors

#eval DsseIntoto.Vectors.staleGate
