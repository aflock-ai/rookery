#!/bin/sh
# build.sh CC OUT KEY : the build host's build command, run inside the checkout. It is not part of
# the reviewed source: it lives on the build host. CC is the host's compiler stand-in. After the
# "compile" the host signs the result with the vendor's code-signing key, the way the real build
# machine signed the installer. Nothing here runs anything but sh, cat and openssl.
set -eu
cc=$1 out=$2 key=$3
mkdir -p "$(dirname "$out")"
sh "$cc" "$out"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$out" -out "$out.sig"
