# product attestor

The `product` attestor records the files that exist in the working directory
after a `cilock run` step completes — the *outputs* of whatever command the
step wrapped (`go build`, `pip install`, `npm install`, `cargo build`, etc.).
It is the canonical "what did this step produce" attestor and sits at the
bottom of the dependency stack for the SBOM, SARIF, SLSA, and inclusion-proof
attestors which all walk the product set.

## Predicate type

| URI                                                | Status     | Subject shape                                  |
|----------------------------------------------------|------------|------------------------------------------------|
| `https://aflock.ai/attestations/product/v0.3`      | **Current**| One `tree:products` subject (Merkle root)      |

v0.3 is a **HARD CUT for production**: only v0.3 is emitted by `cilock run`.
Historical v0.1 and v0.2 attestations remain **verifiable** — a
verify-only `LegacyDecoder` (see `legacy.go`) is registered for both older
predicate type URIs so `cilock verify` can still consume attestations
produced before the cutover. The legacy decoders use distinct registry
names (`product-v0.1`, `product-v0.2`) so they cannot be selected as
producers by `cilock run --attestations product` — that always picks
the v0.3 producer.

## Why v0.3 (briefly)

v0.1 emitted one in-toto subject per file. For large product sets (e.g.
`pip install litellm` ≈ 3,200 files; `npm install next` ≈ 29,000 files) that
exceeded MySQL's 65,535-parameter prepared-statement cap and produced 10+ MB
DSSE envelopes.

v0.2 collapsed the file set into a single `tree:products` subject whose
digest is a hand-rolled hash chain over `(name || 0x00 || file-digest || 0x00)`
per file. That fixed the placeholder explosion but did not produce a tree the
verifier could prove individual file inclusion against without re-walking the
build.

v0.3 publishes the Merkle root of an **RFC 6962** tree over the product set.
The per-file leaves live in a side-channel sidecar; verifiers (or future
auditors) can produce per-file inclusion proofs without re-walking the build.
Verify-only support for v0.1/v0.2 wire format is retained via
`LegacyDecoder` (see above) so old envelopes still flow through
`cilock verify`. New attestations always use v0.3.

## Leaf encoding

This attestor and the inclusion-proof attestor agree on the following leaf encoding (used for both inline leaves and standalone proof verification):

```
leafPreHash = sha256(file-digest-bytes-raw32)
```

The Merkle wrapper (`attestation/merkle`) accepts only fixed-length 32-byte
leaves so that its API contract stays clean. We therefore pre-hash the
leaf at this attestor, then pass the 32-byte pre-hash into
`merkle.NewTree([][]byte)`. The wrapper applies RFC 6962's own 0x00 leaf
prefix internally, so the **actual leaf hash the tree commits to** is:

```
H(0x00 || sha256(file-digest))
```

This:

- binds content only: the path is not part of the leaf hash, so two files
  with the same content produce the same leaf. Path authenticity comes from
  the DSSE signature over the inline leaves or the inventory reference;
- preserves the wrapper's HashSize-leaf invariant;
- keeps the root free of build-host paths, so it can be rebuilt from file
  digests alone (Archivista discovery).

Leaves are deduped by digest (the lexicographically smallest path survives)
and sorted by (digest, path) before tree construction
(`inclusionproof.DedupAndSortByDigest`), so the root depends only on the
set of file contents, never on filesystem walk order.

## Predicate JSON

```json
{
  "merkleRoot":    "9c6f...d3a1",
  "treeSize":      30142,
  "hashAlgorithm": "sha256",
  "construction":  "RFC6962"
}
```

The predicate also carries the per-file `leaves` array inline (path, fileDigest, leafHash per entry) unless it is detached (see [Inline leaves](#inline-leaves)), making every product file directly verifiable from the signed attestation. The fixed-size fields above are O(1) regardless of product count; the leaves array scales with treeSize.

## Inline leaves

With the generic constructors the signed envelope carries the full `leaves` array inline — every `(path, fileDigest, leafHash)` triple. Under the compact evidence profile, which is cilock's default (`DefaultEvidenceProfile = "compact"`, inline budget 131072 bytes in `cilock/internal/config/evidence.go`), an inventory that exceeds the byte budget or cannot preserve all paths is detached and the predicate carries an `inventory` reference instead of `leaves`. When leaves are inline, the product attestation is self-contained: no sidecar or separate inclusion-proof envelope is needed for per-file verification. Library consumers holding an `*Attestor` can call `BuildSidecar()` to produce the `rookery.inclusion-proof.sidecar/v0.1` shape if needed for interoperability purposes.

The sidecar is **NOT signed** and **NOT** part of the attestation envelope.
Producers may discard it. Verifiers may demand it from the producer for
inclusion-proof generation. The plumbing for *where* the CLI writes this
file from `cilock run` is the inclusion-proof attestor's responsibility.

## Configuration

The CLI namespaces every attestor option, so the flag the parser accepts is
`--attestor-product-<option>`. The bare option name is the internal registration
name and is **not** a flag.

| Flag                                | Default | Purpose                                                    |
|-------------------------------------|---------|------------------------------------------------------------|
| `--attestor-product-include-glob`   | `*`     | Only paths matching this glob are recorded as products.    |
| `--attestor-product-exclude-glob`   | (none)  | Paths matching this glob are removed from the product set. |
| `--attestor-product-max-products`   | `10000` | Refuse a run recording more products than this; `0` disables. |

Filtering happens before tree construction, so the root reflects only the
products that survive filtering.

`--attestor-product-exclude-glob` takes **one** pattern and is not repeatable —
it is bound by `cmd.Flags().String`, so pflag keeps the last occurrence and
discards the rest. Put every tree in a single brace alternation.

## Determinism guarantees

- Same logical product set → same root, regardless of host OS.
- Insertion order of the underlying filesystem walk does not affect the root.
- The hash algorithm and Merkle construction are both pinned in the predicate
  so verifiers can refuse anything that claims another shape.
