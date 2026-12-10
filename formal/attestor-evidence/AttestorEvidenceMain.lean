/-
  `lake exe attestor-evidence-eval`: print every vector row as one JSON line, with the model's own answer, for the Go
  differential tests to replay. The rows are AttestorEvidence.Json.vectorsText; the committed copy is
  vectors/attestor-evidence.json and its staleness gate is AttestorEvidence/VectorsGate.lean.
-/
import AttestorEvidence.VectorsJson

def main : IO Unit := IO.print AttestorEvidence.Json.vectorsText
