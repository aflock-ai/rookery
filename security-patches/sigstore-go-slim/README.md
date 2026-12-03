# Vendored fork: github.com/sigstore/sigstore-go (slim)

TestifySec-maintained fork of upstream sigstore-go **v1.3.0**, linked by cilock
through a `replace` in `cilock/go.mod`, which `go.work` builds honour too. Like
every security-patches fork it is not a `go.work` member, so the rookery lint
does not hold upstream's code to our rules, and `vet-sigstore-go-slim` vets it
in module mode. Only cilock's
`-tags sigstore_verify` build (`cilock verify-bundle`) links sigstore-go.

## Why it exists

Upstream `pkg/tlog/entry.go` parses Rekor v1 log entries with rekor's generated
Swagger models (`rekor/pkg/generated/models`, `pkg/types/*`, `pkg/verify`).
Those packages link the go-openapi stack (23 modules) plus `oklog/ulid`,
`go-viper/mapstructure`, `in-toto-golang` and `go-pathspec`. A verifier calls
none of that code beyond a few hundred lines of parsing and validation.

Measured on linux/amd64, `-trimpath -ldflags "-s -w"`, cilock with
`-tags sigstore_verify`: 225 -> 198 modules, -2,228,480 bytes. Module depth
(longest import chain in module hops) 11 -> 10.

Nothing is dropped: Rekor v1 and v2, SET, inclusion proof and checkpoint,
SCT, TSA and the TUF trusted-root fetch behave as upstream.

## What changed

- `pkg/tlog/rekorv1.go` (new): a port of exactly the rekor v1.5.3 behaviour
  sigstore-go reaches. That is `UnmarshalProposedEntry` (first JSON value, numbers
  kept), the kind and semver dispatch for the three types upstream registers
  (hashedrekord 0.0.1, dsse 0.0.1, intoto 0.0.2), each type's hand-written
  `DecodeEntry`, the generated `Validate` rules, each type's cross-validation
  (hashedrekord signature check, dsse and intoto envelope verification), and
  `verify.VerifyInclusion` plus `VerifyCheckpointSignature`. The crypto is not
  reimplemented: `rekor/pkg/pki/x509` and `rekor/pkg/util` are called
  unchanged, and neither links go-openapi.
- `pkg/tlog/entry.go`: points at `rekorv1.go`. The deprecated `NewEntry` takes
  a local `RekorV1InclusionProof` instead of `*models.InclusionProof`.
- `pkg/testing/ca/ca.go`: registers the three rekor entry types itself (tlog's
  imports used to do it) and converts its inclusion proof for `NewEntry`.
- Packages cilock does not use are not vendored: `pkg/sign`, `examples`,
  `test/`, `cmd/`. Upstream's own tests are not vendored either.

Error messages differ from upstream. Accept and reject decisions do not.

## Patch: ML-DSA (#24619)

sigstore/sigstore v1.10.8 cannot load an ML-DSA (FIPS 204) verifier, so
sigstore-go refused every ML-DSA trusted root and bundle. This patch adds
that, and changes no decision for any other key type.

- `pkg/mldsasig` (new): a `signature.Verifier` for pure ML-DSA with the empty
  context (FIPS 204 §5.3). It refuses a digest-only check, a signature of the
  wrong length, a non-empty context and HashML-DSA. `LoadDefaultVerifier`
  (and `LoadCertificateVerifier`, which names an ML-DSA certificate in a
  binary without ML-DSA as `ErrUnavailable`) hands an ML-DSA key to it
  and every other key to sigstore/sigstore unchanged. `ParsePublicKey` reads a trusted root's
  ML-DSA key and refuses it unless its parameter set is the one the key
  details (`ML_DSA_44/65/87`) declare. Built with `go1.27`; the
  `mldsa_go126.go` stub and a `GOFIPS140=v1.0.0` build refuse with
  `ErrUnavailable`.

- `pkg/root/trusted_root.go`: `ParseTransparencyLogs` accepts `ML_DSA_*` log
  keys through `mldsasig.ParsePublicKey`.
- `pkg/verify/signature.go`: a leaf certificate's key loads through
  `mldsasig.LoadCertificateVerifier`.

Fulcio chains with ML-DSA certificates need no change: crypto/x509 verifies
them. A root may now list an ML-DSA log beside classical ones without the
whole root being refused, but no log proof made with an ML-DSA key verifies
yet, because none of the formats defines one: the Rekor v1 SET is ECDSA
only, rekor's v1 checkpoint and rekor-tiles' v2 note key hash take only
ECDSA, Ed25519 and RSA, and Rekor v1 body cross-checks and v2 entry hashes
need a prehash algorithm for the artifact key. SCTs and RFC 3161 timestamps
(digitorus/timestamp) do not take ML-DSA either. Each refuses.
`pkg/verify/mldsa_test.go` verifies ML-DSA bundles end to end against an
ML-DSA trusted root.

## Patch: composite ML-DSA (#24619)

RFC 10073 composites via rookery/compositesig: `pkg/mldsasig/composite.go`
(bundle signatures, keys) and `pkg/root/composite_chain.go` (CA chains).

## How it is held to upstream

- Every vendored file other than the ones listed under "What changed" and
  "Patch: ML-DSA" is
  upstream's byte for byte: `UPSTREAM.json` records each one's sha256 and
  `upstream_pin_test.go` (`TestVendoredFilesAreUpstream`) fails on any edit,
  addition or removal. Review only the fork-owned files.
- `pkg/tlog/internal/upstream/entry.go` is upstream's `pkg/tlog/entry.go`
  byte for byte (package clause aside). `upstream_pin_test.go` checks its
  sha256 against `UPSTREAM.json`.
- `pkg/tlog/parity_test.go` runs upstream and fork side by side and compares
  every observable of a parsed entry (parse, `ValidateEntry`, `Signature`,
  `PublicKey`, both digest getters, panics) and of `VerifyInclusion`. The
  inputs are real public-good bundles, a virtual Sigstore, freshly signed bodies
  for every digest length and envelope path, and tens of thousands of
  structured mutations of all of them. `FuzzParityBody` extends this
  (`go test -fuzz FuzzParityBody ./pkg/tlog`).
- `cilock/internal/sigstorebundle/slim_pin_test.go` fails when cilock's
  `go.mod` selects a sigstore-go or rekor version other than the one
  `UPSTREAM.json` names.

## Bumping sigstore-go or rekor

1. Re-copy the vendored packages from the new upstream and re-apply the
   changes above. Re-read rekor's per-type `DecodeEntry` and `Unmarshal`; the
   1.5.x hand-written decoders replaced a generic mapstructure path.
2. Replace `pkg/tlog/internal/upstream/entry.go` with the new upstream file
   and update `UPSTREAM.json` (versions and sha256).
3. Run the parity tests and the fuzz target until both are clean.

The best end state is upstream: the same port, offered to sigstore-go, would
retire this fork.

License: Apache-2.0 (see LICENSE), as upstream.
