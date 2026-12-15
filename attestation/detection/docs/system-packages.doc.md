---
title: system-packages
description: The cilock system-packages attestor records the build host's installed OS package inventory (name and version) before materials are gathered, signing it into in-toto evidence.
sidebar_position: 28
examples_repo: 14-system-packages
---

Records the installed OS package inventory of the build host before materials are gathered.

## What it captures

Top-level fields on the predicate:

- `os` — fixed string `linux`, set by the backend.
- `distribution` — value of the `ID=` line from `/etc/os-release` (e.g. `ubuntu`, `debian`, `fedora`, `rhel`, `almalinux`, `ol`, `sles`, `opensuse-leap`, `amzn`).
- `version` — value of the `VERSION_ID=` line from `/etc/os-release`.
- `packages` — list of installed packages, each with:
  - `name` — package name
  - `version` — package version string
- `digest`: `cryptoutil.DigestSet`, the SHA-256 of the package set alone: the JSON of `os`, `distribution`, `version` and `packages` (beside an empty `digest`). It covers none of `database`, `mounts`, `mountNamespace` or `postCommand`, so it is the same for the same package set on any host and at any time; the signature over the whole predicate is what binds those.
- `database` — optional `path` and `digest` (SHA-256) of the package database the list was read from (`/var/lib/dpkg/status` on Debian). Present only when parsing that file yields the same list as the package manager; never set by the RPM backend. On Linux it also carries `stat` (`device`, `inode`, `size`, `mtimeNs`, `ctimeNs`) of the file the bytes came from, taken from the open handle; the database is recorded only when that stat is the same before the read, after the read, and after the package query.
- `mounts` and `mountNamespace`: the mount table (`/proc/self/mountinfo`: `id`, `parent`, `device`, `root`, `mountPoint`, `fsType`, `source`, octal escapes undone) and the mount namespace (`/proc/self/ns/mnt`) the attestor ran under. Absent when the table could not be read and parsed whole.
- `postCommand`: a second read made after the command finished (the attestor's `Finalize`, which runs after every stage): `database` (the same path with its `digest` and `stat` again; absent when there was no first-read database, or the file is gone or changed during the read), `mounts` and `mountNamespace`. A consumer compares it with the first read: a different digest, inode or ctime means the database changed while the build ran, even when an update was rolled back to the same bytes.

Predicate type `https://aflock.ai/attestations/system-packages/v0.2`. v0.1 envelopes (no `stat`, `mounts` or `postCommand`) still decode.

Supported backends:

- **RPM** — selected when `ID` is `fedora`, `rhel`, `centos`, `rocky`, `almalinux`, `ol`, `amzn`, `amazon`, `sles`, `sles_sap`, `suse`, `opensuse`, `opensuse-leap` or `opensuse-tumbleweed`, or when any family named in `ID_LIKE` is one of them (a RHEL rebuild declares `ID_LIKE="rhel centos fedora"`). Shells out to `/usr/bin/rpm -qa --qf '%{NAME}\t%{VERSION}\n'`.
- **Debian / Ubuntu** — selected for everything else: `debian`, `ubuntu`, or any unrecognized `ID`. Shells out to `/usr/bin/dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\n'` (with `--admindir` when `/var/lib/dpkg/status` exists) and keeps only installed packages (status `?i`), dropping removed-but-configured (`rc`) and half-installed entries.

No `apk`, no Arch `pacman`, no Homebrew, no per-package architecture or source fields — only `name` and `version` are emitted.

## When to use

For container-image and VM build provenance where downstream policy needs to know the exact OS package set baked into the build environment. Pair with `oci` or `sbom` attestors when you also need image-layer or component-graph data.

## Flags

None. Backend selection is automatic based on `/etc/os-release`.

## Output shape

```json
{
  "os": "linux",
  "distribution": "ubuntu",
  "version": "22.04",
  "packages": [
    { "name": "libc6", "version": "2.35-0ubuntu3.4" },
    { "name": "openssl", "version": "3.0.2-0ubuntu1.10" }
  ],
  "digest": {
    "sha256": "..."
  },
  "database": {
    "path": "/var/lib/dpkg/status",
    "digest": { "sha256": "..." },
    "stat": { "device": 2049, "inode": 1835321, "size": 2541033, "mtimeNs": 1765700000000000000, "ctimeNs": 1765700000000000000 }
  },
  "mounts": [
    { "id": 22, "parent": 1, "device": "8:1", "root": "/", "mountPoint": "/", "fsType": "ext4", "source": "/dev/sda1" }
  ],
  "mountNamespace": "mnt:[4026531841]",
  "postCommand": {
    "database": { "path": "/var/lib/dpkg/status", "digest": { "sha256": "..." }, "stat": { "inode": 1835321 } },
    "mounts": [ { "id": 22, "mountPoint": "/" } ],
    "mountNamespace": "mnt:[4026531841]"
  }
}
```

## Gotchas

- **Backend detection reads `/etc/os-release` only.** It does not probe for the presence of `dpkg`, `rpm`, or `apk` binaries. If `/etc/os-release` is missing or unreadable, the Debian backend is selected, but `Attest` then fails with the file's open error, so no inventory is produced.
- **Unknown distributions fall through to the Debian backend.** Running on Alpine, Arch, or any distro whose `ID` and `ID_LIKE` name no RPM family will attempt `/usr/bin/dpkg-query` and fail at `Attest` time with the underlying exec error.
- **Hard-coded absolute paths** (`/usr/bin/dpkg-query`, `/usr/bin/rpm`) are used to defeat PATH manipulation. Distros that ship these binaries elsewhere will not work without symlinks.
- **Package metadata is minimal.** Only `name` and `version` are captured — no architecture, epoch, release, source package, or signing key info.
- **The post-command read needs a finalizing run.** `cilock run` finalizes every attestor after the command and so fills `postCommand`; a run without that pass leaves it absent, which a consumer must read as "not checked".
- **ctime has the kernel's timestamp granularity.** Two replacements of the database inside one timestamp tick that also reuse the inode number would look unchanged; dpkg's own runs take far longer than a tick.
- **`digest` names the package set, not the predicate.** It is computed over `os`, `distribution`, `version` and `packages` only, so two runs over the same package set carry the same digest whatever their database, mounts or post-command read.

## CLI example

Real OS package inventory. The attestor reads `/etc/os-release` to detect the distribution, picks the right backend (`rpm -qa` on RHEL/Amazon, `dpkg-query` on Debian), and emits a name+version inventory.

```bash
cilock run --step host-packages \
  --signer-file-key-path key.pem --outfile attestation.json --workingdir . \
  --attestations system-packages \
  -- echo "captured host packages" 
```

Validated against Amazon Linux 2023 (real RPM inventory). Exposed a bug (filed): `ID=amzn` wasn't mapped to the RPM backend, causing AL2023 to fall through to Debian. Patched. See the full real-data example at [https://github.com/aflock-ai/attestor-compliance-examples/tree/main/14-system-packages](https://github.com/aflock-ai/attestor-compliance-examples/tree/main/14-system-packages).

## See also

- [Catalog row](../reference/attestor-catalog)
- Upstream: [witness/system-packages.md](https://github.com/in-toto/witness/blob/main/docs/attestors/system-packages.md)
