# Vendored fork: github.com/digitorus/timestamp

TestifySec-maintained fork of upstream `github.com/digitorus/timestamp` at
**v0.0.0-20250524132541-c45532741eea** (BSD-2-Clause, `LICENSE` kept).
Upstream's own README is `README.upstream.md`.

## Why it exists

Issue #24619 (post-quantum migration). This package creates and parses RFC
3161 timestamp tokens for Judge's TSA and for cilock and the rookery
attestation library. The fork lets a token's SignerInfo be ML-DSA (RFC 9882)
or composite ML-DSA (RFC 10082), on top of the pkcs7 fork beside it.

## Patches

### No SHA-1 SignerInfo

No library change: `CreateResponseWithOpts` with a SHA-1 `opts` is refused by
the pkcs7 fork (`pkcs7.ErrSHA1Refused`), and so is parsing a token whose
SignerInfo is SHA-1 (tested in the pkcs7 fork). Tests: `sha1_test.go`.

### ML-DSA tokens (RFC 9882 SignerInfo)

No library change: `CreateResponseWithOpts` with an ML-DSA `crypto.Signer`
produces an ML-DSA SignerInfo whose digestAlgorithm is the `opts` hash, and
`Parse`/`ParseResponse` verify it, through the pkcs7 fork. An `opts` digest
RFC 9882 Table 1 does not allow for the key is refused there. Tests:
`mldsa_test.go` (all three parameter sets, a token signed by another key, a
flipped signature bit).

### CreateRequest hashes all of its input

`timestamp.go`: `CreateRequest` uses `io.Copy`. Upstream broke on `io.EOF`
before hashing the bytes returned with it (a `gzip.Reader` does that), and
replaced any other read error by `h.Write`'s nil, looping forever. Tests:
`createrequest_test.go`.

### Other fork-owned files

- `go.mod`: upstream's, plus `replace github.com/digitorus/pkcs7 => ../pkcs7`
  so the fork's own tests build against the pkcs7 fork, as every consumer
  does. `go mod tidy` then leaves no `go.sum`.
- `timestamp_example_test.go`: `ExampleCreateRequest_ParseResponse` renamed
  `Example_createRequestParseResponse`. `go vet` (which `go test` runs)
  refuses upstream's name because `CreateRequest` is a function with no
  `ParseResponse` method, so upstream's package fails `go test`. Its
  `Output:` block is removed too, so `go test` compiles the example without
  running it: it posts to freetsa.org and compared that TSA's live
  certificate names.
- `go.sum`: none (not vendored); with the replace there is nothing to sum.

Every patch is listed here, with the files it touches, when it lands.

## Not vendored

Upstream's `.github/` (upstream CI, no Go code) and `go.sum` (above).

## How it is held to upstream

As for the pkcs7 fork: `jade/internal/forkpin` checks `UPSTREAM.json`
against the published module checksum, and every file here against it
except those `forkpin.Pins` lists as fork-owned.

Baseline (go1.27.4, upstream as published): `go test .` fails to build
because `go vet` rejects `timestamp_example_test.go`
(`ExampleCreateRequest_ParseResponse refers to unknown field or method`);
with `-vet=off` every test passes. With the rename above, `go test .` passes.

## Wiring

Same consumers and `replace` lines as `../pkcs7/README.md` lists.
