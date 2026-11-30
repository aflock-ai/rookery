#!/bin/sh
# fetch.sh FROM TO : a stand-in for downloading the toolchain. The real download came from a
# forum-posted link to a file-sharing site; here FROM is a local file and nothing touches a network.
set -eu
mkdir -p "$(dirname "$2")"
cp "$1" "$2"
