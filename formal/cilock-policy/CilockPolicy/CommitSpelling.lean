/-
  CilockPolicy.CommitSpelling: commit binding reads a git attestation under
  every spelling the engine resolves to git/v0.1, and no other type.

  The engine counts an attestation as git when
  `attestation.ResolveLegacyType(type)` is git/v0.1 (`commit_binding.go`,
  `witnessCommitHashes` and `signedCommitHashes`). The model reads the same
  class through `typeMeets` and the engine's own spelling relation
  (`Options.typeEqv`). The two agree for git because git/v0.1 has only the
  witness.dev alias: no rename, supersession or upgrade (`legacy.go`), so
  `EquivalentTypes` and `ResolveLegacyType` name the same class for it.
-/
import CilockPolicy.Verify

namespace CilockPolicy.CommitSpelling

def gitW : String := "https://witness.dev/attestations/git/v0.1"
def gitNext : String := "https://aflock.ai/attestations/git/v0.2"
def k : String := "0123456789abcdef0123456789abcdef01234567"
def other : String := "89abcdef0123456789abcdef0123456789abcdef"

/-- The engine's relation over these spellings (diffTypeEqv computes the same
    pairs from `EquivalentTypes`). -/
def opts : Options :=
  { now := 0, seeds := [], commit := some k, typeEqv := [(gitW, gitType), (gitType, gitW)] }

def coll (as : List Attestor) : Collection :=
  { name := "s", isCollection := true, predicateType := "", subjects := [], hardenedGit := false,
    attestors := as, materials := [], products := [], leavesOk := true, inlineMaterials := false,
    backRefs := [] }

/-- A witness.dev git attestation naming the commit binds the collection. -/
theorem witness_git_binds : commitOk opts (coll [⟨gitW, 0, some k, .absent⟩]) = true := by decide

/-- Every git attestation must name the commit, whatever its spelling: an
    aflock git for the commit beside a witness.dev git for another commit is
    not bound. -/
theorem witness_git_other_commit_refuses :
    commitOk opts (coll [⟨gitType, 0, some k, .absent⟩, ⟨gitW, 0, some other, .absent⟩]) = false := by decide

/-- A future git version is not a git attestation: alone, it binds nothing. -/
theorem future_git_is_not_git : commitOk opts (coll [⟨gitNext, 0, some k, .absent⟩]) = false := by decide

/-- Without the relation (the exact-type reading the model used before), the
    witness.dev spelling the engine accepts is refused. -/
theorem exact_reading_refuses_witness_git :
    commitOk { opts with typeEqv := [] } (coll [⟨gitW, 0, some k, .absent⟩]) = false := by decide

end CilockPolicy.CommitSpelling
