# sigstore-conformance bundle-verify vectors

`bundle-verify/` is `test/assets/bundle-verify/` from
[sigstore/sigstore-conformance](https://github.com/sigstore/sigstore-conformance)
at commit `43321d80f52958efa584c6c975716150db62180b` (2026-10-19), unchanged.
That project is Apache-2.0 licensed, as is this repository.

Each directory is one case: `bundle.sigstore.json`, a `README`, and optionally
`artifact`, `identity`, `issuer`, `key.pub` and `trusted_root.json` (see
`bundle-verify/README.md`). A name ending in `_fail` must be refused.

`public-good-trusted-root.json` is the Sigstore public-good `trusted_root.json`
TUF target, fetched with sigstore-go's TUF client on 2026-10-20 (sha256
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`). The
conformance suite fetches it over TUF for the 32 cases that carry no
`trusted_root.json`. Pinning it here lets `TestVerifyBundleConformanceVectors`
(`../../sigstore_conformance_test.go`) run every case offline. This tests the
verifier, not the TUF fetch.

To refresh, copy a newer `test/assets/bundle-verify/`, fetch the current
target, and update the commit, date and sha256 above.
