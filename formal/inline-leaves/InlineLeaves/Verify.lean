/-
  InlineLeaves.Verify: `VerifyInlineRoot` as built (#19523), over an abstract
  hash `H`.

  Paths in the hashed citation lines are rookery-relative, because this directory
  syncs to aflock-ai/rookery. The model is over decoded bytes. The hex layer
  (`hex.DecodeString`, the lowercase `EncodeToString` compare, `EqualFold` on
  the recorded leafHash) is in `InlineLeaves.Hex`; the differential drives it.

  What is not modelled: the `MaxLeaves = 1<<20` cap (the model's theorems hold
  for every leaf count below it, and the engine refuses above it before doing
  anything), and Go's `sort.Slice`, which is not stable. `sort.Slice` is
  pdqsort and is insertion sort for 12 or fewer elements; the model's stable
  sort agrees with it whenever paths are distinct, which the callers enforce.
-/
import InlineLeaves.Merkle

namespace InlineLeaves

/-- One inline leaf, decoded. `recorded` is the producer's recorded leafHash;
    `none` stands for the empty string, which means "not recorded". -/
structure Leaf where
  path : Bytes
  digest : Bytes
  recorded : Option Bytes
deriving DecidableEq, Repr

/-! ### Leaf pre-hashes -/

/-- Content-only (#5559 on): the leaf pre-hash is the hash of the 32-byte
    digest alone. -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:84-87 sha256:1870e73ef43a58797ec5d74ff4cba8d288bb62a1124f46c1fdce3246c6a407f9
def contentPre (H : Bytes → Bytes) (d : Bytes) : Bytes := H d

/-- Path-bound (before #5559): `sha256(path ‖ 0x00 ‖ rawDigest)`. -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:99-105 sha256:0417471b538286b3fced6d8d67c69dba26b7fad00e08081069d856b249c44f89
def pathPre (H : Bytes → Bytes) (p d : Bytes) : Bytes := H (p ++ [0] ++ d)

/-- The bytes each construction hashes to make a leaf. -/
def contentPreimage (d : Bytes) : Bytes := d
def pathPreimage (p d : Bytes) : Bytes := p ++ [0] ++ d

/-! ### Ordering -/

/-- Big-endian numeric value of a byte string. For the equal-length digests
    the verifier admits, hex strings of lowercase digits compare in this
    order too (the engine sorts the hex, `DedupAndSortByDigest`); that
    agreement is checked by the differential, not proved. -/
def key (d : Bytes) : Nat := d.foldl (fun acc b => acc * 256 + b.toNat) 0

/-- Insert into a list sorted by `key`, before the first element it does not
    exceed. -/
def ins (x : Bytes) : List Bytes → List Bytes
  | [] => [x]
  | y :: ys => if key x ≤ key y then x :: y :: ys else y :: ins x ys

def isort : List Bytes → List Bytes
  | [] => []
  | x :: xs => ins x (isort xs)

/-- Adjacent duplicates collapse to one, keeping the first. -/
def dedupAdj : List Bytes → List Bytes
  | [] => []
  | [a] => [a]
  | a :: b :: t => if a = b then dedupAdj (b :: t) else a :: dedupAdj (b :: t)

/-- Sort by digest, then keep one leaf per distinct digest: the canonical
    leaf set of a content-only tree. -/
-- cite: plugins/attestors/inclusion-proof/sidecar.go:186-203 sha256:6bdc28bc9950f067dff0dbd15ccd4a5c94f3debbef2c65c54ce8a22fb0161428
def canon (ds : List Bytes) : List Bytes := dedupAdj (isort ds)

/-- Lexicographic byte order, as Go compares strings. -/
def lexLt : Bytes → Bytes → Bool
  | [], [] => false
  | [], _ :: _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => if a < b then true else if b < a then false else lexLt as bs

def insP (x : Leaf) : List Leaf → List Leaf
  | [] => [x]
  | y :: ys => if lexLt y.path x.path then y :: insP x ys else x :: y :: ys

/-- Stable sort by path. -/
def sortByPath : List Leaf → List Leaf
  | [] => []
  | x :: xs => insP x (sortByPath xs)

/-- `digests[lf.Path] = lf.FileDigest` over the leaves in order: a later leaf
    with the same path replaces an earlier one. -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:59-70 sha256:6c1f0b242a26f32c824104029de89cb1f20bd2d42fc655ca236a36436e96d7fd
def lastWins : List Leaf → List Leaf
  | [] => []
  | l :: t => if t.any (fun m => m.path == l.path) then lastWins t else l :: lastWins t

/-! ### The two reconstructions -/

/-- The root of the content-only tree: `BuildSidecar` over the path-to-digest
    map. -/
-- cite: plugins/attestors/inclusion-proof/sidecar.go:127-162 sha256:661143152ae33362e61b3d988852abce005e84d55daee50f9dac6e74e7cac653
def contentRoot (H : Bytes → Bytes) (L : List Leaf) : Bytes :=
  mth H ((canon ((lastWins L).map Leaf.digest)).map (contentPre H))

/-- The root of the path-bound tree: one leaf per path, sorted by path, no
    digest merging; refused (`none`) when any path is empty. -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:109-127 sha256:0ea1591338dd04282ad71ef272faa83771e450b82ff5b76aff5fd105dcf12e26
def pathRoot (H : Bytes → Bytes) (L : List Leaf) : Option Bytes :=
  if L.any (fun l => l.path.isEmpty) then none
  else some (mth H ((sortByPath L).map (fun l => pathPre H l.path l.digest)))

/-! ### The verdict -/

inductive Cons where
  | content
  | pathBound
deriving DecidableEq, Repr

inductive Verdict where
  | noop               -- no inline leaves: nothing to verify, returns nil
  | accepted (c : Cons)
  | badDigest          -- a digest is not hex or not 32 bytes
  | dupPath            -- two leaves share a path
  | rootMismatch       -- neither construction reproduces the signed root
  | leafHashMismatch   -- a recorded leafHash is not the matching construction's
deriving DecidableEq, Repr

/-- Every recorded leafHash equals this construction's pre-hash. Absent
    (`none`) is skipped. -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:129-139 sha256:ea5df0b3c3f11b14c06072d650f2e33cf34afe404952577982a097ff69ba89c7
def recordedOk (pre : Leaf → Bytes) (L : List Leaf) : Bool :=
  L.all fun l => match l.recorded with
    | none => true
    | some h => h == pre l

/-- No two leaves share a path (the `len(digests) != len(leaves)` guard). -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:75-77 sha256:ec28f1342ec2f98e3a92fe4a45a0113785d58e2852245f87ed65d9ff77ad8ac3
def pathsDistinct : List Leaf → Bool
  | [] => true
  | l :: t => !(t.any (fun m => m.path == l.path)) && pathsDistinct t

def contentLeafPre (H : Bytes → Bytes) (l : Leaf) : Bytes := contentPre H l.digest
def pathLeafPre (H : Bytes → Bytes) (l : Leaf) : Bytes := pathPre H l.path l.digest

/-- `VerifyInlineRoot`, on decoded leaves. `signed` is the signed root;
    `none` is a root no reconstruction can equal (a string that is not the
    lowercase hex of any byte string). -/
-- cite: plugins/attestors/inclusion-proof/inline_root.go:51-95 sha256:da04a02d5ed37334c2d35c1d9149d32b634a64a45322b98fe14fd94db51708a8
def verify (H : Bytes → Bytes) (L : List Leaf) (signed : Option Bytes) : Verdict :=
  if L.isEmpty then .noop
  else if L.any (fun l => l.digest.length != 32) then .badDigest
  else if !pathsDistinct L then .dupPath
  else if signed == some (contentRoot H L) then
    (if recordedOk (contentLeafPre H) L then .accepted .content else .leafHashMismatch)
  else if pathRoot H L != none && signed == pathRoot H L then
    (if recordedOk (pathLeafPre H) L then .accepted .pathBound else .leafHashMismatch)
  else .rootMismatch

end InlineLeaves
