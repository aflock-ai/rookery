#!/bin/sh
# review.sh TGZ : what the second reviewer runs. It lists the dependencies the release declares, so
# the reviewer can see a new one, then copies the exact tarball into approved/. The reviewer's
# decision is the signed `cilock run` around this script: the copy is the product the review
# attestation names by digest.
set -eu
tgz=$1
echo "review of $(basename "$tgz"): dependencies declared by this release"
tar -xzOf "$tgz" package.json | sed -n '/"dependencies"/,/}/p'
mkdir -p approved
cp "$tgz" approved/
