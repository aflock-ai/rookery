---
title: Installation
sidebar_position: 1
---

# Installation

There are five supported ways to get CI/lock running. Signed APT and DNF repositories (`cilock.dev/apt`, `cilock.dev/rpm`) are built by the release pipeline but are not published yet, so on Debian, Ubuntu, Fedora and RHEL use the install script or a prebuilt binary for now.

## 1. Homebrew (macOS / Linux)

The friendliest path for dev and CI machines. The tap is public:

```bash
brew install aflock-ai/tap/cilock
```

Or tap once, then install (and reuse the short name for upgrades):

```bash
brew tap aflock-ai/tap
brew install cilock
```

Upgrade to the latest release:

```bash
brew upgrade cilock
```

Covers macOS (Intel + Apple Silicon) and Linux (x86_64 + arm64); Homebrew pins each download by SHA-256, and the tap formula is auto-bumped by the release pipeline.

For cryptographic provenance verification of the binary, see [Verify the `cilock` binary](./verify-the-cilock-binary.md).

## 2. Prebuilt binary

Binaries are distributed from **[cilock.dev](https://cilock.dev)** — every download is served (and counted) from our own infrastructure, and each artifact is uploaded only after the release pipeline verifies it against the signed release policy (verify-then-upload). Static binaries are published for:

| OS | Architectures |
|---|---|
| Linux | amd64, arm64 |
| macOS (Darwin) | amd64, arm64 |
| Windows | amd64, arm64 (a `.zip` holding `cilock.exe`) |

The Windows build has no `omnitrail` attestor (it is not supported on Windows) and no `--trace` backend.

Every binary is covered by the signed `build` and `source-git` attestations published beside it, and by a keyless Sigstore signature (`.cosign.bundle`). Releases before 4.10.0 publish the Sigstore bundle for Linux only. OS-native signing is a separate matter: the macOS binaries are not signed with an Apple Developer ID or notarized, and the Windows binary has no Authenticode signature. [Verify the `cilock` binary](./verify-the-cilock-binary.md#macos-and-windows-binaries-are-not-os-signed) shows how to check them.

:::info Default binary signer set
The prebuilt `cilock` binary includes **`file`**, **`fulcio`** (keyless) and **`piv`**. That's it for the default release: three signers, for a private key file you own, a keyless ephemeral identity certificate issued by the **TestifySec platform's Fulcio** from your CI's OIDC token, or a key held on a PIV smart card such as a YubiKey. The cloud-broker signers (`kms/aws`, `kms/gcp`, `kms/azure`, `spiffe`, `vault`, `vault-transit`) and the test-only `debug-signer` are **not** in the default — they're opt-in via [`rookery-builder`](../guides/build-a-custom-cilock.md).

This is deliberate. The release binary is the one users verify; shipping debug helpers or cloud-broker clients in it would mean more code to trust and more code to verify, for use cases the default user doesn't need. Same CI/lock, smaller attack surface. The default binary ships every attestor except `sinkhole-flows`, `vsa` and the AWS attestors (`aws-iid`, `aws-codebuild`, `aws-config`; build with `-tags aws_attestors`), which are builder opt-in.
:::

### Quick install

```bash
curl -fsSL https://cilock.dev/install.sh | bash
```

The script runs on Linux and macOS; on Windows, use the [manual download](#manual-download). It auto-detects your OS/arch, resolves the latest stable version from `cilock.dev/dl/manifest.json`, downloads the matching archive, and verifies its SHA-256 against the manifest's per-file digest (falling back to the published `checksums-sha256.txt`). Nothing signs the manifest: it arrives over the same TLS connection as the archive, so that check catches a broken download, not a swapped one.

The script then checks the Sigstore signature on the extracted binary with `openssl`, against a trust root pinned inside the script (Rekor's signed entry timestamp, the Fulcio certificate chain, and the release workflow's identity), and confirms that `cilock version` reports the version you asked for. Linux refuses to install without a valid bundle. On macOS a missing bundle can be covered by a Developer ID signature, if the binary carries one. Because the script itself comes from cilock.dev, read it before you pipe it to a shell. It also needs `openssl` on the machine. It links `git-remote-pushgate` next to `cilock` (see the note below). Knobs:

| Variable | Default | Purpose |
|---|---|---|
| `CILOCK_VERSION` | latest stable | Pin a version, e.g. `v4.6.2`. Required for pre-releases — they don't move `latest`. |
| `CILOCK_BIN_DIR` | `/usr/local/bin` if writable, else `$HOME/.local/bin` | Install directory. |
| `CILOCK_DIST_BASE` | `https://cilock.dev` | Override the distribution origin. |

### Manual download

Each release publishes, under `https://cilock.dev/dl/<version>/`:

| Family | Files | What it's for |
|---|---|---|
| **Binary** | `cilock-<version>-<os>-<arch>.tar.gz` (Windows: `.zip`) | The compressed binary archive. |
| **Checksum** | `cilock-<version>-<os>-<arch>.tar.gz.sha256` (Windows: `.zip.sha256`) | Per-archive SHA-256 sidecar (the same digest the release manifest, `/dl/manifest.json`, records; neither is signed). |
| **Per-platform attestations** | `cilock-<version>-<os>-<arch>.build.att.json` + `.source-git.att.json` | The build and source-git steps' signed DSSE envelopes — the inputs to `cilock verify`. |
| **Signature** | `.cosign.bundle` (all platforms from 4.10.0, Linux only before), `.sign.att.json` (Linux), `.sign.skipped` (macOS, Windows) | A keyless Sigstore signature over the binary, and on Linux the attested `sign` step that made it. On macOS and Windows the `.sign.skipped` marker records that the binary shipped without OS-native code signing (no Developer ID, no Authenticode). |
| **VSA** | `cilock-<version>-<os>-<arch>.vsa.json` | Verification Summary Attestation — the verify result the release pipeline itself computed. |
| **Trust roots** | `fulcio-roots.pem` + `tsa-chain.pem` | The platform Fulcio CA and RFC 3161 TSA chains, for fully offline verification. |
| **Signed policy** | `release-policy.json` (at `https://cilock.dev/policy/`) | The DSSE-signed release policy, anchored to the **TestifySec Platform Root CA** and the release workflow identity. |

```bash
# OS: linux|darwin   ARCH: amd64|arm64
VERSION=v4.6.2
OS=linux
ARCH=amd64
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
fi && tar xzf "${ARCHIVE}" cilock && chmod +x cilock && ./cilock version
```

:::note git-remote-pushgate
[`cilock pushgate connect`](../reference/cli.md) sets a
`pushgate::` push URL, and git runs `git-remote-pushgate` for it. That program is
cilock under another name: a symbolic link to `cilock` in the same directory.
Both need CI/lock 4.7.0 or later; 4.6.2 and earlier have neither. From 4.7.0,
Homebrew and the install script create it. The `.deb`/`.rpm` packages and the AUR
package are built to create it too, but neither repository is published. After a manual download or a source build, create it
yourself next to the `cilock` you put on `PATH`:

```bash
ln -s cilock "$(dirname "$(command -v cilock)")/git-remote-pushgate"
```

It must be a symbolic link, not a copy. Windows is not supported yet.
:::

:::tip macOS / Apple Silicon
Use `OS=darwin` and `ARCH=arm64` on Apple Silicon (M1 and later), or `ARCH=amd64` on Intel Macs. Running a Linux binary on macOS fails with `zsh: exec format error`.
:::

:::tip Windows
Windows ships as a `.zip` holding `cilock.exe`, and the install script does not cover it. In PowerShell:

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $VERSION = "4.10.0"
  $ARCHIVE = "cilock-$VERSION-windows-amd64.zip"
  $BASE = "https://cilock.dev/dl/v$VERSION"
  Invoke-WebRequest "$BASE/$ARCHIVE" -OutFile $ARCHIVE -UseBasicParsing
  Invoke-WebRequest "$BASE/$ARCHIVE.sha256" -OutFile "$ARCHIVE.sha256" -UseBasicParsing
  # Refuse unless the archive matches its own line in the sidecar
  $line = @(Get-Content "$ARCHIVE.sha256" | Where-Object { $_.EndsWith("  $ARCHIVE") })
  if ($line.Count -ne 1) { throw "$ARCHIVE.sha256 has no single line for ${ARCHIVE}; do not run it" }
  if ((Get-FileHash $ARCHIVE -Algorithm SHA256).Hash -ne $line[0].Split(" ")[0]) { throw "SHA-256 mismatch for ${ARCHIVE}; do not run it" }
  # Extract into a directory this run creates, so the cilock.exe that runs is the one just checked
  $DEST = "cilock-$VERSION"
  New-Item -ItemType Directory $DEST | Out-Null
  Expand-Archive $ARCHIVE -DestinationPath $DEST -ErrorAction Stop
  & (Join-Path $DEST "cilock.exe") version
}
```

The recipe is one block, so the first failure stops all of it. A pasted line-by-line recipe would carry on past a failed checksum, and `Expand-Archive` does not overwrite a `cilock.exe` that is already there. If a `cilock-<version>` directory is left from an earlier run, the recipe refuses to reuse it; delete it and run the recipe again.

`cilock.exe` has no Authenticode signature. Path 2 of [Verify the `cilock` binary](./verify-the-cilock-binary.md#macos-and-windows-binaries-are-not-os-signed) checks its provenance.
:::

The SHA-256 check proves the bytes match the published checksums. To **cryptographically verify** the binary against the TestifySec platform signing identity — flagless `cilock verify` against the signed release policy + the per-platform attestation — see [Verify the `cilock` binary](./verify-the-cilock-binary.md).

## 3. GitHub Action

For GitHub Actions workflows, use the [`aflock-ai/cilock-action`](https://github.com/aflock-ai/cilock-action) Action. It downloads its own variant binary at runtime (containing every attestor — including `secretscan`, `govulncheck`, `slsa`, `inclusion-proof`, the trace-enabled product attestor) and wraps your commands.

```yaml
permissions:
  id-token: write   # required for keyless OIDC signing (Sigstore default)
  contents: read

steps:
  - uses: aflock-ai/cilock-action@d39bb9b17e392520f9e7eef17cf355c027a5c283 # v1.0.4, a reviewed full commit SHA; the tag is a comment
    with:
      step: build
      platform-url: ${{ vars.CILOCK_PLATFORM_URL }}   # your administrator-approved origin
      command: "go build -o myapp ./cmd/myapp"
      attestations: environment git github product sbom secretscan govulncheck slsa
      enable-sigstore: "true"
      hashes: "sha256"
      trace: "true"      # ptrace network egress + file ops; required by hermetic Rego gates
```

`attestations` defaults to `environment git github` when omitted. The example uses a version tag, which can move. For an immutable action reference, review and pin the full 40-character commit SHA. An exact version tag is not equivalent to a SHA pin. See [GitHub's guidance](https://docs.github.com/en/actions/reference/security/secure-use#using-third-party-actions).

**Dogfood pattern:** CI/lock's own release pipeline attests each platform binary with the `cilock` CLI rather than this Action: `cilock run --step release-build-<os>-<arch> --platform-url <platform> -- go build ...`, signed keyless with the workflow's identity. See [`.github/workflows/release.yml`](https://github.com/aflock-ai/rookery/blob/main/.github/workflows/release.yml).

For a real five-step pipeline (lint, SAST, test, build+SBOM, docker build), see the [GitHub Actions tutorial](../tutorials/github-actions-pipeline.md). See the [GitHub Action reference](../reference/github-action.md) for the full input list.

## 4. GitLab CI template

For GitLab CI, include the reusable template:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/aflock-ai/cilock-action/v4.6.2/gitlab/cilock.gitlab-ci.yml'

build:
  extends: .cilock
  variables:
    # Required: an https:// directory holding <version>/cilock-action_linux_<arch>.tar.gz
    # and <version>/checksums.txt. The job stops without it.
    CILOCK_ACTION_BASE_URL: "https://mirror.example.internal/cilock-action"
    CILOCK_STEP: build
    CILOCK_COMMAND: "go build -o myapp ./cmd/myapp"
```

See the [GitLab component reference](../reference/gitlab-component.md) for the full variable list.

<span id="4-build-from-source" />
<span id="5-build-from-source" />

<span id="build-from-source"></span>

## 5. Build from source

The `cilock` binary lives in the [rookery monorepo](../ecosystem/rookery.md) at `cilock/cmd/cilock/main.go`. You'll need [Go 1.26+](https://go.dev/dl/).

```bash
git clone https://github.com/aflock-ai/rookery
cd rookery/cilock
GOWORK=off CGO_ENABLED=0 go build -trimpath -o cilock ./cmd/cilock/
./cilock version
```

`GOWORK=off` is required because the default Go workspace is set up for monorepo development; `CGO_ENABLED=0` produces a static binary matching the released artifacts.

This rebuilds the **default** binary (the `file`, `fulcio` and `piv` signers and the default attestor set). To compose a binary with a different plugin set, use the [`rookery-builder`](../guides/build-a-custom-cilock.md) — it generates a real CI/lock with whatever attestors and signers you specify. The release pipeline (`.github/workflows/release.yml`) is the canonical template for a full multi-arch signed release build.

## Verifying your install

Whichever path you pick, sanity-check with:

```bash
cilock version
cilock attestors list
```

The `attestors list` output shows every attestor compiled into the binary, plus markers for which are always-run (`material`, `product`, `command-run`) and which are enabled by default. See [Getting Started](./first-attestation.md) to actually run it.
