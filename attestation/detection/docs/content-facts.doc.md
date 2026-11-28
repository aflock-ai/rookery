---
title: content-facts
description: The cilock content-facts attestor records, for every file a traced build read, what kind of bytes it holds and whether those bytes occur verbatim in a signed product, fail-closed.
sidebar_position: 90
---

Records two facts about every file the traced build read, computed at attest time while the read files and the products are both still on disk: what the file's bytes are, and whether those bytes appear verbatim inside a product. A verifier that holds only digests cannot compute either one later. The vulnhash engine reads them to tell a start-up configuration read (a locale table, a zoneinfo file, `openssl.cnf`) from data the build put into its product.

## What it captures

The attestor runs after command-run and product. Its inputs are the sha256 of every file in each traced process's `openedfiles` and `versionReads`, and the leaves of the product tree. For each read file whose bytes on disk still hash to the recorded digest (8 MiB or less), it sniffs a class, and records it only when it is `data` or `text-config`:

- `data`: TZif (zoneinfo), a glibc locale category file, a gettext `.mo`, `ld.so.cache`, `locale-archive`, `gconv-modules.cache`;
- `text-config`: UTF-8 INI text with at least one `[section]` and only comments, sections and `key = value` lines;
- `code`: ELF, Mach-O, PE, `#!` scripts, wasm, JVM class, Lua bytecode, CPython `.pyc`, `ar`, zip;
- `unknown`: anything else.

Each `data` or `text-config` file of at least 16 bytes is then searched for, with `bytes.Contains`, in every product file. Gzip, zip (stored and deflated) and tar are expanded, nested to depth 4, so an npm `.tgz`, a wheel and a container image tar are searched member by member. Only plain zips are read: no prefix other than a launcher script (a Python zipapp, an executable jar), unique entry names, store or deflate, every byte accounted for by the listed entries and the central directory; any other zip shape makes the scan incomplete. A pre-POSIX tar is found by its header checksum, and GNU sparse entries are read reconstructed. A product is scanned only when its bytes on disk hash to the digest in the product tree.

Predicate fields, all keyed by hex sha256:

- `class`, `size`: per `data` or `text-config` read file, the only classes searched. A read with no `class` is `code`, `unknown`, or changed since the trace hashed it.
- `checked`, `inProduct`: per searched file; `inProduct` means the bytes were found.
- `complete`, `reason`: `false` with a reason when any product could not be searched completely. Then `checked` and `inProduct` are empty.
- `productDigests`: sorted digests of the products scanned.
- `scanner`: the rule set, `contentfacts/v0.4` (v0.3's rules, recording only the searched classes; v0.3 also recorded `code` and `unknown`, which on a traced build of jade was 2.7 MB of a 5.3 MB statement).

## Why this shape

The predicate carries facts about bytes, never a verdict about a package. Whether a read is build environment is decided by the engine from these facts plus the trace. The rules are a copy of the vulnhash engine's `content.go`; `scanner` names the copy so the two cannot drift silently.

## Validate it locally

```bash
cilock run --step build --trace -o build.att.json -- go build -o app .
jq '.payload | @base64d | fromjson | .predicate.attestations[] | select(.type | contains("content-facts")) | .attestation' build.att.json
```

A Go binary that imports `time/tzdata` shows its zoneinfo reads with `inProduct: true`.

## How a verifier consumes this

Use the facts only when `complete` is true and `productDigests` equals the set of product digests in the same signed collection. A read file with no `class`, or with `checked` absent, has no content fact: treat it as unknown.

## Notes

- On by default for a traced run: `cilock run --trace` without `-a` attaches it through auto-detection, beside the attestors cilock detects anyway, and changes no other attestor. An explicit `-a` list is exact and runs no detection, so name it there (`-a content-facts`). An untraced run attaches it only with `-a content-facts` or `CILOCK_CONTENT_FACTS` set, and `--workload manual` turns detection off. Without a traced command-run, or without products, it records `complete: false`.
- cilock-action builds its own attestor list and runs no auto-detection: add `content-facts` to `attestations` with `trace: true`.
- It never fails the build. An error records `complete: false` with the reason.
- Cost: one read of each product and each expanded member, and one `bytes.Contains` per member per data file still unfound. Bounded at 2 GiB per product, 8 GiB expanded, 1 GiB per member, 64 GiB of total search work, 256 MiB of data files held for the search, and 512 MiB for a product plus the expanded buffers alive at once (Go may hold up to about twice that before a collection); over a bound the scan is incomplete.

## Gotchas

- A transformed copy (compressed by a format other than gzip, zip or tar, base64, re-encoded) is not found. xz, zstd, bzip2, 7z, lz4, lzma, lzop, compress, rpm, deb/ar, cpio, cab, xar, squashfs, rar and lzip products or members make the scan incomplete rather than claim absence.
- A product that changed after the product attestor hashed it, or a directory product, makes the scan incomplete.
- A `#!` script that carries a compressed stream or a tar after its text (a self-extracting installer) makes the scan incomplete. An archive appended to or compressed inside a binary is not expanded: a compressed embed is the accepted residual.
- A read file that changed after the trace hashed it gets no fact.

## See also

- [`command-run`](./command-run)
- [`product`](./product)
- [Catalog row](../reference/attestor-catalog)
