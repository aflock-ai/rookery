/- Staleness gate: `lake build` runs the check below. It reads no
   environment, so no switch can skip it into a cached pass. It also holds
   the model to each case's intent (see Vectors.lean). -/
import InlineLeaves.Vectors

#eval InlineLeaves.Vectors.staleGate
