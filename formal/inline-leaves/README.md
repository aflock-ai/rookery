# Formal model: inline-leaf Merkle root verification (Lean 4)

A Lean 4 model of `VerifyInlineRoot` (#19523), which accepts a signed Merkle
root rebuilt under either of two leaf constructions, and proofs that the two
cannot be confused (#20123, design: `docs/design/planned/formal-inline-leaves.md`).
Paths in `-- cite:` lines are rookery-relative, because this directory syncs
to aflock-ai/rookery.

SHA-256 is an opaque function. Collision resistance is never an axiom: a
theorem that needs it concludes `... ∨ Collision H`, and a corollary assumes
`¬ Collision H` explicitly. The only structural hypothesis is `Sized H`
(32-byte outputs), proved of the real `sha256`.

## Results

| theorem | what it says |
|---|---|
| `mth_inj` | equal RFC 6962 roots mean equal leaf sequences, or `H` collides |
| `preimage_lengths`, `no_dual_preimage` | a content-only leaf preimage is 32 bytes, a path-bound one is `\|path\| + 33`: no preimage is both |
| `no_dual_leaf_hash`, `no_dual_recorded` | one leaf hash that reads under both constructions is a collision |
| `accepted_spec` | `accepted c` means `c` rebuilt the root and every recorded leafHash is `c`'s pre-hash |
| `mixed_recorded_refused`, `mixed_refused`, `no_dual_recorded_mixed` | a mixed tree is never accepted |
| `rebuilds_unique` | under no collision the two constructions cannot both rebuild one root |
| `content_sound`, `content_sound_unconditional` | content-only acceptance means the digest set is exactly the signed one, with no precondition on the caller |
| `pathBound_sound` | path-bound acceptance means the (path, digest) multiset is exactly the signed one |
| `confusion_coincides`, `confusable_refused`, `badDigest_of_length` | the 34-byte "digest" `path ‖ 0x00 ‖ D` would hash to the path-bound leaf of `(path, D)`; the length check refuses it for every hash and every root |
| `attack_would_reproduce_root`, `attack_refused` | the same at real SHA-256, decided by the kernel |
| `content_complete`, `pathBound_complete` | a producer-built tree of either construction verifies |
| `real_*`, `captured_fixture_*`, `honest_path_bound_verifies` | real SHA-256 trees, mixed trees, and the captured production fixture, decided by the kernel |
| `dup_path_refused` | `VerifyInlineRoot` refuses any repeated path itself (at #19523 a repeated path let a leaf escape the root; the callers refused it first) |
| `mem_canon`, `sortByPath_perm`, `lastWins_of_distinct` | what the sort, dedup and path-to-digest map preserve |

Every theorem depends only on Lean's core axioms (`propext`, `Quot.sound`,
`Classical.choice`); `InlineLeaves/Audit.lean` prints them on every build and
`#core_axioms` (`AuditCmd.lean`) fails the build on any other. `Negative.lean`
builds a theorem on a foreign constant and asserts `#core_axioms` rejects it.
Kernel witnesses use `decide +kernel`, never `native_decide`.

The executable SHA-256 (`Sha256.lean`) is held to digests it did not produce
(`Sha256Vectors.lean`): the NIST examples and the padding boundaries
(0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128 bytes), the latter computed with
`shasum -a 256`.

## Build

```bash
cd subtrees/rookery/formal/inline-leaves
lake build        # Lean 4.34.1 via elan; no Mathlib
```

## Not proved

SHA-256 collision resistance (a hypothesis where used); that the engine's
compact-range tree equals RFC 6962 MTH (stated in the model, held by the
differential); `sort.Slice` order for equal paths; the `MaxLeaves` cap.

The spec is the asset: if the code changes, the as-built half can be rebuilt
from the cited lines in a day, and the proofs then say whether it still holds.
