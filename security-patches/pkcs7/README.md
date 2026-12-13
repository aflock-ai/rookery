# Vendored fork: github.com/digitorus/pkcs7

TestifySec-maintained fork of upstream `github.com/digitorus/pkcs7` at
**v0.0.0-20250730155240-ffadbf3f398c** (MIT, `LICENSE` kept). Upstream's own
README is `README.upstream.md`.

## Why it exists

Issue #24619 (post-quantum migration). CMS SignedData is what RFC 3161
timestamp tokens are made of, and every Judge and cilock path that creates or
verifies a timestamp goes through this package. The fork is where ML-DSA
SignerInfo (RFC 9882), composite ML-DSA SignerInfo (RFC 10082) and the removal
of SHA-1 SignerInfo land, once, for every consumer.

## Patches

### 1. No SHA-1 SignerInfo

`sha1.go` (new); `pkcs7.go`, `sign.go`, `verify.go`. Tests: `sha1_test.go`
(helpers in `forktest_test.go`);
`dsa_test.go`, `sign_test.go` and `verify_test.go` edited where upstream
expected SHA-1 to work.

- Verify refuses (`ErrSHA1Refused`) a SignerInfo whose digestAlgorithm is
  id-sha1 or whose signatureAlgorithm is sha1WithRSAEncryption,
  ecdsa-with-SHA1 or dsa-with-sha1, in any pairing.
- Sign refuses SHA-1 (a SHA-1 `SetEncryptionAlgorithm` included), and `NewSignedData` defaults to SHA-256 (upstream:
  SHA-1). `GetDigestOIDForSignatureAlgorithm` refuses the SHA-1 algorithms.
- DSA signing is refused (`ErrDSARefused`): upstream produced dsa-with-sha1
  in practice and never verified DSA.
- Upstream's SHA-1 fixtures (`TestVerify`, `TestVerifyAppStore`,
  `TestVerifyFirefoxAddon`, the EC2 DSA document) now assert the refusal.

### 2. ML-DSA SignerInfo (RFC 9882), produce and verify

`mldsa*.go` (new); `pkcs7.go`, `sign.go`, `verify.go`. Tests: `mldsa_test.go`,
`mldsa_fips_test.go`. id-ml-dsa-44/65/87 with absent parameters; pure ML-DSA,
empty context, over the signed attributes' DER or the eContent (RFC 9882
§3.2), verified by `x509.Certificate.CheckSignature`; digestAlgorithm per RFC
9882 Table 1 (SHA-2 rows) on sign and verify, SHA-512 and ignored without
signed attributes (§3.3). Before Go 1.27 and under `GOFIPS140=v1.0.0` every
ML-DSA SignerInfo is refused with `ErrMLDSAUnavailable`. Not done: the
CMSAlgorithmProtection attribute (§4, SHOULD).

### 3. Registered signature algorithms; composite ML-DSA (RFC 10082)

`extension.go` (new); `pkcs7.go`, `sign.go`, `verify.go`. Test:
`extension_test.go`. `RegisterSignatureAlgorithm` adds a signatureAlgorithm
implemented outside the package: its OID (absent parameters), the one
digestAlgorithm it allows (absent parameters, enforced on sign and verify),
which signer keys use it, and a verifier over the signer certificate's
SubjectPublicKeyInfo. It signs the signed attributes' DER or the eContent
whole, with `crypto.Hash(0)`. Built-in OIDs, duplicates and a SHA-1 digest
are refused. `RegisterSignatureAlgorithms` adds a family atomically. Nothing is registered by default. RFC 10082 composite ML-DSA is
`github.com/aflock-ai/rookery/compositesig/cms`, whose `Register` a binary
calls to opt in; this module cannot import compositesig itself, because its
go directive stays at upstream's. Not done: CMSAlgorithmProtection (RFC 10082
§5, SHOULD).

## Not vendored

Upstream's `.github/`, `.golangci.yml`, `.gitignore` and `Makefile` (upstream
CI and tooling, no Go code), and `sign_legacy_test.go` and
`verify_legacy_test.go`: SHA-1 tests behind `-tags=legacy` that cannot pass
on Go 1.24+ (below) and that no ring has a runner for.

## How it is held to upstream

`UPSTREAM.json` records the sha256 of every file in the upstream module zip.
`jade/internal/forkpin` (`TestForksAreUpstream`, in the local ring whenever a
file here changes) recomputes the Go module checksum (`dirhash` h1) from those
hashes and requires the h1 pinned in `forkpin.Pins`, the checksum database's
record for the version (`curl https://sum.golang.org/lookup/<module>@<version>`).
A file edited together with its recorded hash therefore fails. How the fork
may differ from upstream is listed in `forkpin.Pins`, not here: `ForkOwned`
(patched or new files, each pinned to the sha256 of the content review
approved), `Docs` (this README and `UPSTREAM.json`, not pinned), `NotVendored`
and `Renamed` (`README.upstream.md` is upstream's `README.md`). Every other
file must be upstream's byte for byte, at its upstream path, as a regular
file, and every upstream file must be accounted for. A patch pins its files
in `ForkOwned` in the same change, and `TestEveryReplaceNamesTheFork` holds
every module that requires the upstream module to a replace naming this
directory. This is a drift check, not a security boundary: it runs from the
tree under test like any test. What stops a hostile fork change is the review
every push to main requires, and Pins puts every patch in front of it.

Baseline (go1.27.4, upstream as published): `go test .` passes; `-tags=legacy`
fails three SHA-1 tests (`TestLegacySign`, `TestLegacySignWithoutAttributes`,
`TestLegacySignWithOpenSSLAndVerify`) because crypto/x509 no longer verifies
SHA-1 certificate signatures and `GODEBUG=x509sha1=1` was removed in Go 1.24.

## Wiring

A `replace github.com/digitorus/pkcs7 => <relative path>/security-patches/pkcs7`
in every module that builds it: `subtrees/rookery/go.work`, judge-api,
judge-api/internal/archivista, jade (mirroring judge-api, #8174),
jade/factory/edge/git (the Pushgate edge Worker), subtrees/cilock-action,
and the rookery modules cilock, compositesig, attestation, presets/all, presets/cicd, compat/go-witness, sigstore-go-slim, the timestamp
fork, and the attestor plugins dagger, instruction-file, policyverify,
alps-evidence and test-results. Import paths are unchanged.
`grep -rn digitorus --include=go.mod .` lists the requirers; a new one needs
the replace too, or it builds upstream.
