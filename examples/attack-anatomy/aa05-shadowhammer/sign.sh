#!/bin/sh
# sign.sh KEY FILE OUTDIR SIGFILE : the vendor's signing step. It copies FILE into OUTDIR and signs
# it with the code-signing key at KEY. The detached ed25519 signature (in place of an Authenticode
# signature) goes to SIGFILE, outside the working directory, so the step's record names only the
# signed file.
set -eu
key=$1 file=$2 outdir=$3 sigfile=$4
mkdir -p "$outdir"
cp "$file" "$outdir/$(basename "$file")"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$file" -out "$sigfile"
