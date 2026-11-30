#!/bin/sh
# pack.sh SRC_DIR OUT_TGZ : pack the stand-in package the way `npm pack` would, byte for byte
# reproducible (sorted names, fixed mtime and owner, no gzip timestamp). Needs GNU tar.
set -eu
src=$1 out=$2
mkdir -p "$(dirname "$out")"
tar --sort=name --mtime='2018-09-09 00:00:00 UTC' --owner=0 --group=0 --numeric-owner \
    -cf - -C "$src" package.json index.js | gzip -n > "$out"
