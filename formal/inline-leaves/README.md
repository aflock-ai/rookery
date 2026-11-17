# Formal model: inline-leaf Merkle root verification (Lean 4)

A Lean 4 model of `VerifyInlineRoot` (#19523), which accepts a signed Merkle
root rebuilt under either of two leaf constructions, and proofs that the two
cannot be confused (#20123, design: `docs/design/planned/formal-inline-leaves.md`).
Paths in `-- cite:` lines are rookery-relative, because this directory syncs
to aflock-ai/rookery.

SHA-256 is an opaque function. Collision resistance is never an axiom: a
theorem that needs it concludes `... ∨ CollidesOn H S`, and a corollary assumes
`¬ CollidesOn H S` explicitly, where `S` is the finite list of pre-images the
verifier hashes for the leaves in question (`inputs`, `scopeL`, `contentScope`,
`pathScope`). The only structural hypothesis is `Sized H` (32-byte outputs),
proved of the real `sha256`.

**Why scoped.** These statements were first written over `Collision H`, "two
distinct inputs, anywhere, with one output". A hash with 32-byte outputs has
such a pair by pigeonhole (`sized_collision`, proved here from the `256^32 + 1`
inputs `[]`, `[0]`, `[0, 0]`, ...), so `Sized H ∧ ¬ Collision H` is
unsatisfiable (`sized_not_collision_free`; at SHA-256,
`unscoped_assumptions_unsatisfiable`). `rebuilds_unique`, `mixed_refused`,
`no_dual_recorded_mixed`, `pathBound_complete` and `sha256_no_dual_recorded`
assumed it, so they said nothing about SHA-256, and every `... ∨ Collision H`
conclusion was true for a trivial reason. The scoped `CollidesOn H S` is
decidable on a concrete `S`, and `collidesOn_inhabited` has the kernel check
`¬ CollidesOn sha256 S` for each scope on concrete trees. The theorem
statements changed accordingly: the hypothesis and disjunct name a finite scope
instead of "any input". The proofs are the same reductions; the scope is the
pre-images they already pair up.

## Results

| theorem | what it says |
|---|---|
| `mth_inj` | equal RFC 6962 roots mean equal leaf sequences, or two distinct pre-images the two trees hash share a hash (`CollidesOn H (inputs a ++ inputs b)`) |
| `preimage_lengths`, `no_dual_preimage` | a content-only leaf preimage is 32 bytes, a path-bound one is `\|path\| + 33`: no preimage is both |
| `no_dual_leaf_hash`, `no_dual_recorded` | one leaf hash that reads under both constructions is a collision between the two named pre-images |
| `accepted_spec` | `accepted c` means `c` rebuilt the root and every recorded leafHash is `c`'s pre-hash |
| `mixed_recorded_refused`, `mixed_refused`, `no_dual_recorded_mixed` | a mixed tree is never accepted |
| `rebuilds_unique` | with no collision among the pre-images `verify` hashes (`scopeL`), the two constructions cannot both rebuild one root |
| `content_sound`, `content_sound_unconditional` | content-only acceptance means the digest set is exactly the signed one, with no precondition on the caller, or a collision in `contentScope` |
| `pathBound_sound` | path-bound acceptance means the (path, digest) multiset is exactly the signed one, or a collision in `pathScope` |
| `confusion_coincides`, `confusable_refused`, `badDigest_of_length` | the 34-byte "digest" `path ‖ 0x00 ‖ D` would hash to the path-bound leaf of `(path, D)`; the length check refuses it for every hash and every root |
| `attack_would_reproduce_root`, `attack_refused` | the same at real SHA-256, decided by the kernel |
| `content_complete`, `pathBound_complete` | a producer-built tree of either construction verifies |
| `real_*`, `captured_fixture_*`, `honest_path_bound_verifies` | real SHA-256 trees, mixed trees, and the captured production fixture, decided by the kernel |
| `sized_collision`, `sized_not_collision_free`, `unscoped_assumptions_unsatisfiable` | why the scope: any `Sized` hash collides, so the unscoped hypothesis is unsatisfiable |
| `*_inhabited`, `collidesOn_inhabited`, `leaf_hashes_differ` | non-vacuity at SHA-256: every scoped hypothesis holds on concrete trees, the corollaries' conclusions are then real verdicts |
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

SHA-256 collision resistance on the scoped pre-images (a hypothesis where used, checked by the kernel only on the concrete trees in `Witness.lean`); that the engine's
compact-range tree equals RFC 6962 MTH (stated in the model, held by the
differential); `sort.Slice` order for equal paths; the `MaxLeaves` cap.

The spec is the asset: if the code changes, the as-built half can be rebuilt
from the cited lines in a day, and the proofs then say whether it still holds.
