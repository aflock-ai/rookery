#!/bin/sh
# pack.sh OUT_TGZ DIR... : pack the stand-in toolchain (the DIRs overlaid, in order) byte for byte
# reproducibly: sorted names, fixed mtime and owner, no gzip timestamp. Needs GNU tar.
set -eu
out=$1; shift
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
for d in "$@"; do cp -R "$d"/. "$stage"/; done
mkdir -p "$(dirname "$out")"
tar --sort=name --mtime='2015-03-01 00:00:00 UTC' --owner=0 --group=0 --numeric-owner \
    -cf - -C "$stage" . | gzip -n > "$out"
