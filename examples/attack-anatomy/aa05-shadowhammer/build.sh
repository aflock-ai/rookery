#!/bin/sh
# build.sh SRC_DIR OUT : the vendor's build workflow. A stand-in for compiling the updater:
# the "binary" is the source text, so the result is byte for byte reproducible.
set -eu
mkdir -p "$(dirname "$2")"
cat "$1/liveupdate.txt" > "$2"
