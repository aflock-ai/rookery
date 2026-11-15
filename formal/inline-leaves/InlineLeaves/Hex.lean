/-
  InlineLeaves.Hex: the string layer of `VerifyInlineRoot`. The leaves arrive
  as hex strings; the signed root is compared as a string; a recorded
  leafHash is compared with `strings.EqualFold`.

  `verifyStr` is the model the differential runs. It reduces every string
  question to the byte-level `verify`:

  * a digest that is not hex (odd length, a non-hex character) or not 32
    bytes decodes to a leaf `verify` answers `badDigest` for;
  * a recorded leafHash is `none` when empty, and otherwise the bytes it
    decodes to. `EqualFold` against the lowercase hex of the 32-byte wanted
    hash holds exactly when the string is valid hex of those bytes in either
    case (no non-hex character case-folds to one). A string that is not valid
    hex becomes `some []`, which is never a 32-byte hash;
  * the signed root is compared exactly, so it matches only as the lowercase
    hex of the bytes it decodes to (an uppercase root never matches).
-/
import InlineLeaves.Verify

namespace InlineLeaves

/-- Go's `hex.DecodeString`: even length, `0-9a-fA-F`. -/
def nib (c : Char) : Option Nat :=
  if '0' ≤ c ∧ c ≤ '9' then some (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then some (c.toNat - 55)
  else none

def hexDecodeL : List Char → Option Bytes
  | [] => some []
  | [_] => none
  | a :: b :: t => do
    let x ← nib a
    let y ← nib b
    let r ← hexDecodeL t
    pure ((x * 16 + y).toUInt8 :: r)

def hexDecode (s : String) : Option Bytes := hexDecodeL s.toList

/-- `hex.EncodeToString`: lowercase. -/
def hexLower (b : Bytes) : String :=
  String.ofList (b.flatMap fun x => [Nat.digitChar (x.toNat / 16), Nat.digitChar (x.toNat % 16)])

/-- A leaf as the Go struct has it: the path's bytes and two strings. -/
structure StrLeaf where
  path : Bytes
  fileDigest : String
  leafHash : String
deriving Repr, Inhabited

def toLeaf (l : StrLeaf) : Leaf :=
  { path := l.path
    digest := (hexDecode l.fileDigest).getD []
    recorded := if l.leafHash = "" then none else some ((hexDecode l.leafHash).getD []) }

def rootOpt (s : String) : Option Bytes :=
  match hexDecode s with
  | some b => if hexLower b = s then some b else none
  | none => none

/-- `VerifyInlineRoot` on the strings the Go function takes. -/
def verifyStr (H : Bytes → Bytes) (L : List StrLeaf) (root : String) : Verdict :=
  verify H (L.map toLeaf) (rootOpt root)

def Verdict.name : Verdict → String
  | .noop => "noop"
  | .accepted .content => "accepted-content"
  | .accepted .pathBound => "accepted-path"
  | .badDigest => "bad-digest"
  | .dupPath => "dup-path"
  | .rootMismatch => "root-mismatch"
  | .leafHashMismatch => "leaf-hash-mismatch"

end InlineLeaves
