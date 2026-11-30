#!/bin/sh
# build.sh TOOLCHAIN_TGZ OUT_APP : a stand-in for "build the app with this Xcode". The linker adds
# every object file in the toolchain's sdk/lib to the app, the way the tampered Xcode's extra
# object got into every app it built. Nothing is compiled and nothing runs.
set -eu
tgz=$1 out=$2 here=$(cd "$(dirname "$0")" && pwd)
tc=$(mktemp -d)
trap 'rm -rf "$tc"' EXIT
tar -xzf "$tgz" -C "$tc"
{ cat "$here/src/app/main.src"; for o in "$tc"/sdk/lib/*.o; do cat "$o"; done; } > "$out"
