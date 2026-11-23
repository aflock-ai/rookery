# Releasing cilock — unified versioning + propagation

All three cilock release surfaces ship under **one** version (e.g. `v2.0.0-rc1`),
with the **monorepo as the source of truth**. The version is **tag-driven** — no
source file stores it; a hardcoded version string is a bug to be eliminated.

## Source of truth

`v2.0.0-rc1` is defined once: the **git tag** pushed to the testifysec/judge
monorepo, whose `.github/workflows/release-fanout.yml` builds cilock from
`subtrees/rookery`. `aflock-ai/rookery` is a mirror of that subtree, refreshed
at GA tags, and releases nothing itself. Everything derives
from it at build time:

| Surface | How it gets the version | Edit needed to cut vX.Y.Z |
| --- | --- | --- |
| **cilock binary** (rookery) | tag → `release-fanout.yml` → ldflags `-X .../cilock/cli.Version` | **tag only** |
| **cilock-action** | tag → `release-fanout.yml` → ldflags `-X main.version=<ver>`; archives on cilock.dev | **tag only** (the GA mirror moves `@vN` on **stable only**) |
| **cilock-docs** (cilock.dev) | catalog generated from the cilock binary; downloads/manifest from the R2 publisher | **tag only** once hardcoded version strings are de-hardcoded (see Follow-ups) |

`version.go` stays `var Version = "dev"` (the ldflags sentinel). `.go-version`
(Go toolchain) and the policy-schema `v1` in `release-v1.policy.json` are **not**
the product version — never sweep them into a version bump. The
`aflock.ai/attestations/...` predicate URIs are **identifiers, not web hosts** —
never rewrite them.

## Cutting a release

1. Land the platform-trust + version-correct release pipeline (the ldflags
   target must be `cli.Version`, not `internal/cmd.Version`, or the binary
   reports `dev`).
2. **Tag the monorepo** `vX.Y.Z` → `release-fanout.yml` builds + platform-signs
   the binaries, attestations and VSAs. Rookery's own `release.yml` is a
   retired stub that only fails (testifysec/judge#8744); never tag
   `aflock-ai/rookery` by hand.
3. Do not tag cilock-action. `release-fanout.yml` builds its binary, the shim
   fetches it from `cilock.dev/dl/<tag>/`, and on a GA its
   `dispatch-oss-mirror` job runs `oss-mirror.yml` (`jade release mirror`),
   which pushes the tag to `aflock-ai/rookery` and `aflock-ai/cilock-action`.
4. **Publish to cilock.dev**: `npm run publish:release -- --dir ./dist/vX.Y.Z
   --version vX.Y.Z`. The publisher only uploads; it runs no `cilock verify` of
   its own, so feed it only artifacts that a blocking `cilock verify` already
   passed (in the monorepo, `release-fanout.yml`'s `verify` job). Pre-releases do
   **not** move `manifest.latest`.

## Propagation test matrix — "everything updates on a release cut"

After cutting `vX.Y.Z`, assert each row. Any divergence = drift.

| Artifact | Expected after release | Verify |
| --- | --- | --- |
| cilock `--version` | prints `vX.Y.Z`, **not** `dev` | extract released linux-amd64, `./cilock version` |
| binary archives | `cilock-X.Y.Z-<os>-<arch>.tar.gz` exist; no stale version | list `cilock.dev/dl/vX.Y.Z/` (see the R2 row) |
| VSAs | per-platform `*.vsa.json` present | `cilock.dev/dl/vX.Y.Z/` |
| cilock-action binary | first stderr line is `cilock-action vX.Y.Z (platform: cli)` | download `cilock_action-X.Y.Z-linux-amd64.tar.gz` from `cilock.dev/dl/vX.Y.Z/`, run it |
| cilock-action `@vX.Y.Z` | shim downloads from `cilock.dev/dl/vX.Y.Z/` | smoke workflow pinned to `@vX.Y.Z`, read the shim's "Downloading…" log |
| cilock-action `@vN` alias | for an **RC**, `@vN` still points at the prior **stable** (not the RC) | `git ls-remote --tags …/cilock-action vN` → assert SHA is prior stable |
| R2 versioned objects | `vX.Y.Z/` prefix has all tarballs/attestations/SBOMs/VSAs/checksums | list R2 / hit a `cilock.dev/dl/vX.Y.Z/...` path → 200 |
| R2 `manifest.latest` | advances only on **stable** (RC leaves it unchanged) | fetch `cilock.dev/dl/manifest.json` → assert `latest` |
| `cilock.dev/install.sh` | resolves the intended version (stable; RC pinned explicitly) | run the resolution path; assert the tag + that it fetches from `cilock.dev` |
| docs "verified against" | generated from the actual binary (not hardcoded) | `npm run gen:catalog` then `git diff` shows the version, catalog-drift gate passes |
| end-to-end coherence | binary `--version`, archive name, R2 dir, docs catalog all read `X.Y.Z` | collect all four, assert they normalize to the same version |

## Footguns (already mitigated / to watch)

- **`@vN` alias on pre-releases** — `jade release mirror` force-pushes the
  `vN` alias to `aflock-ai/cilock-action` (`jade/cmd/release_mirror.go`), and
  `oss-mirror.yml` refuses a non-GA tag, so an RC never re-points `@vN`
  consumers.
- **`manifest.latest` on RC** — the publisher does not promote a pre-release to
  `latest`; RC users pin explicitly.
- **`/releases/latest` excludes pre-releases** — install.sh resolves "latest"
  from `cilock.dev/dl/manifest.json` (stable), not the GitHub API; RC is pinned
  via `CILOCK_VERSION`.
- **Mirror lag** — the public `aflock-ai/rookery` and `aflock-ai/cilock-action`
  repos move only when `oss-mirror.yml` succeeds after a GA, and a mirror
  failure does not fail the release. Until a re-run (`gh workflow run
  oss-mirror.yml -f tag=vX.Y.Z`) succeeds, `@vN` consumers stay on the prior
  tag.

## Follow-ups (de-drift cilock-docs)

cilock-docs hardcodes the binary at `v1.1.0` (installation / verify / catalog /
compatibility docs) and the action at `v1.0.x` (quickstart-ci / github-action).
These must become a templated/generated version (Docusaurus var + a
catalog-drift CI gate) so docs track the tag instead of silently lying. Tracked
separately from this versioning baseline.
