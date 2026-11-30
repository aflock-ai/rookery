---
id: verify-the-cilock-binary
title: Verify the `cilock` binary
description: How to verify a downloaded cilock. SHA-256 integrity, the keyless Sigstore signature, and full provenance verification against the platform-signed release policy using the DSSE envelopes published beside every binary on cilock.dev. macOS and Windows binaries are not OS-signed; the Sigstore and provenance checks are how to verify them.
sidebar_position: 2
---

# Verify the `cilock` binary

Pick the level of rigor you want: a checksum (Path 1), a Sigstore signature check, or full provenance (Path 2). **Path 2 is strictly stronger than Path 1.** They use only files published on cilock.dev, plus public Sigstore for the signature check. No GitHub Releases, no platform login.

## 🟢 30-second integrity check (Path 1)

**For most users.** Confirms the bytes you downloaded are the bytes the release pipeline published, using the per-archive SHA-256 sidecar:

```bash
# OS: linux|darwin   ARCH: amd64|arm64
VERSION=v4.6.2
OS=darwin
ARCH=arm64
ARCHIVE="cilock-${VERSION#v}-${OS}-${ARCH}.tar.gz"
BASE="https://cilock.dev/dl/${VERSION}"

curl -fsSLO "${BASE}/${ARCHIVE}"
curl -fsSLO "${BASE}/${ARCHIVE}.sha256"

# Integrity: the bytes match the published checksum. The sidecar also lists
# the release's attestation files, so take only the archive's line. Any one of
# sha256sum (coreutils), shasum (perl) or openssl computes the digest.
want="$(grep " ${ARCHIVE}\$" "${ARCHIVE}.sha256" | cut -d' ' -f1)"
if command -v sha256sum >/dev/null; then got="$(sha256sum < "${ARCHIVE}" | cut -d' ' -f1)"
elif command -v shasum >/dev/null; then got="$(shasum -a 256 < "${ARCHIVE}" | cut -d' ' -f1)"
elif command -v openssl >/dev/null; then got="$(openssl dgst -sha256 < "${ARCHIVE}" | awk '{print $NF}')"
else got=""; echo "no sha256sum, shasum or openssl: install coreutils or openssl, then rerun" >&2
fi
# A missing line, a mismatch or no digest tool stops the recipe here, before
# anything is extracted or run.
if [ "${#want}" -eq 64 ] && [ "${got}" = "${want}" ]; then echo "${ARCHIVE}: OK"
else echo "${ARCHIVE}: FAILED sha256 check; do not run it" >&2; false
fi && tar xzf "${ARCHIVE}" cilock
```

If integrity is all you want, run `./cilock version` now. Otherwise do the Sigstore check below first, and run the binary only after it passes.

The install script does the same SHA-256 check automatically, against the digest recorded for the archive in the release manifest, [`/dl/manifest.json`](https://cilock.dev/dl/manifest.json). Nothing signs the manifest. It arrives over the same TLS connection as the archive, so this check is integrity, like the sidecar's. (The 4.4.0 installer's log line calls the manifest signed. It is not.) Current installers then also run the Sigstore check below, with `openssl` against a trust root pinned in the script.

**What this proves:** integrity. The archive was not corrupted in transit. It does **not** prove who built it; the Sigstore check and Path 2 do.

## Sigstore signature check

Each release signs the `cilock` binary inside every archive with `cosign sign-blob`, keyless, from the release workflow's GitHub identity (`release-fanout.yml` in `testifysec/judge`), and records it in Rekor. The signature ships as `cilock-<version>-<os>-<arch>.cosign.bundle`. From 4.10.0 every platform has one; earlier releases have it for Linux only. This needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and the archive from Path 1. The recipe runs `./cilock version` only after `cosign verify-blob` succeeds.

```bash
tar xzf "${ARCHIVE}" cilock
STEM="${ARCHIVE%.tar.gz}"
curl -fsSLO "${BASE}/${STEM}.cosign.bundle"
cosign verify-blob \
  --bundle "${STEM}.cosign.bundle" \
  --certificate-identity-regexp "^https://github\.com/testifysec/judge/\.github/workflows/release-fanout\.yml@refs/(heads/main|tags/${VERSION})\$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  cilock && ./cilock version
```

On Windows the archive is a `.zip` holding `cilock.exe`, and the bundle name drops `.zip` instead of `.tar.gz` (`cilock-<version>-windows-<arch>.cosign.bundle`). Extract `cilock.exe`, then pass it to the same `cosign verify-blob` command in place of `cilock`.

The identity pattern accepts a run at the version's tag or on `main`, because releases are dispatched from `main` with the tag as an input. The install script runs the same verification itself with `openssl`, against a trust root pinned inside the script, so a plain `install.sh` run already covers it.

**What this proves:** the release workflow's GitHub identity signed this binary, and Rekor logged it. It does not check the build against the release policy; Path 2 does.

:::note The installer itself is not signed
`install.sh.sig` and `install.sh.cert` do not exist, so any instructions referencing them will fail. The script's own trust is TLS to cilock.dev, which is why it is written to be read before you run it. Path 2 removes that dependency.
:::

## 🔴 Full provenance verify (Path 2)

**For auditors and anyone who wants proof of who built the binary and how.** Every release publishes its evidence beside the binary: the **build** and **source-git** DSSE envelopes and the platform-signed **release policy**. A trusted, release-built `cilock` checks the whole chain fully offline, anchored on the platform trust roots **embedded in the verifier at build time** — nothing fetched below acts as a trust anchor:

```bash
VERSION=4.6.2
PLAT=darwin-arm64
BASE="https://cilock.dev/dl/v${VERSION}"

curl -fsSLO "${BASE}/cilock-${VERSION}-${PLAT}.tar.gz"
curl -fsSLO "${BASE}/cilock-${VERSION}-${PLAT}.build.att.json"
curl -fsSLO "${BASE}/cilock-${VERSION}-${PLAT}.source-git.att.json"
curl -fsSL  "https://cilock.dev/policy/release-policy.json" -o release-policy.json

tar xzf "cilock-${VERSION}-${PLAT}.tar.gz" cilock

# Run the verify with a cilock you ALREADY trust — never ./cilock verifying itself:
TRUSTED_CILOCK=/path/to/a/cilock/you/already/trust   # e.g. a prior install
"$TRUSTED_CILOCK" verify ./cilock \
  --policy release-policy.json \
  --attestations "cilock-${VERSION}-${PLAT}.build.att.json" \
  --attestations "cilock-${VERSION}-${PLAT}.source-git.att.json" \
  -s sha1:a24dda66cf64b0a2394a70e36b32b7b369ec5ecc \
  --offline
```

**What this proves:** the policy signature chains to the TestifySec Platform Root CA with a valid RFC 3161 timestamp; the `build` and `source-git` envelopes were signed by the release workflow's keyless identity; and the binary you extracted is the exact subject those envelopes attest.

**Trust note — provenance verification requires a cilock you already trust.** Every input above — binary, policy, envelopes — came from the same origin, and so would the verifier if you ran the fresh download: a compromised origin can ship a `cilock` that simply **reports success**, no consistent evidence required. So running the downloaded binary against these files is at most a *functional smoke check* (it executes, the flags parse) — never an authenticity result. Use a **previously installed, trusted cilock** as the verifier: a release-built cilock embeds the platform Fulcio + TSA roots and the release policy-signer identity (inspect with `cilock version`), so trust anchors in *your* binary and the recipe needs no `--policy-*` trust flags. If your trusted verifier is a stock or source build with no embedded trust, supply `--policy-ca-roots`/`--policy-timestamp-servers` from a channel you trust **independently** of cilock.dev — feeding it the roots published beside the binary hands the download control of its own trust anchors.

The per-version `verification` block in [`/dl/manifest.json`](https://cilock.dev/dl/manifest.json) is the machine-readable index of every file above.

For the fully air-gapped variant of this flow — including verifying with **no network at all** after one download — see [Verify a release offline](./verify-a-release-offline.md).

## macOS and Windows binaries are not OS-signed

OS-native signing (an Apple Developer ID with notarization, Windows Authenticode) is switched off in the release workflow: `RELEASE_SIGNED_PUBLISH_ENABLED` defaults to `false` and no OS signing credentials are configured. Each macOS and Windows archive therefore ships a `.sign.skipped` marker, a one-line file that begins `unsigned: cilock signing skipped for <os>/<arch>`. The Sigstore `.cosign.bundle` from the section above is separate, and from 4.10.0 it is published for these platforms too.

On macOS, neither binary is signed with an Apple Developer ID or notarized. The Apple Silicon binary carries only the ad-hoc signature the Go linker adds, and the Intel binary has no signature at all, so Gatekeeper's assessment (`spctl --assess --type execute`) rejects both. On Windows, `cilock.exe` has no Authenticode signature, so Windows cannot tie it to a publisher.

The release attestations do not depend on OS signing. Every platform publishes its own `build` and `source-git` envelopes, and the release pipeline verifies each binary against the signed release policy before it uploads it. So both checks on this page work on every platform. For Path 1 on Windows, use the PowerShell recipe under [Manual download](./installation.md#manual-download). For Path 2, extract `cilock.exe` from the zip and pass it as the subject, with the `windows-amd64` envelopes; the verifier can run on any OS, as long as it is a `cilock` you already trust.

**Browser downloads on macOS.** Gatekeeper evaluates files that carry the `com.apple.quarantine` attribute. Browsers set it. `curl` does not, which is why the install script and the `curl` recipes on this page run without a Gatekeeper prompt. If you downloaded the archive in a browser and macOS refuses to open `cilock`, run Path 1 and Path 2 first. Once both pass, clear the attribute:

```bash
xattr -d com.apple.quarantine ./cilock
```

## Troubleshooting

- **`policy signature` / `TSA verify` failures** — you are probably holding the retired `release-v1.policy.json` from an old instruction. The current signed policy is only ever `https://cilock.dev/policy/release-policy.json`.
- **`no passed collections present` for `source-git`**: pass the release commit with `-s sha1:<commit>` (`commit` for this version in [`/dl/manifest.json`](https://cilock.dev/dl/manifest.json)). The `source-git` step attests the commit, not the binary.
- **`no attestations satisfied step`** — both envelopes are required: the policy declares a `source-git` step *and* a `build` step.
- **Checksum mismatch in Path 1** — stop; re-download once, and if it persists do not run the binary.
