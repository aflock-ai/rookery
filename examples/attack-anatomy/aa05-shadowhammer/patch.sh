#!/bin/sh
# patch.sh OLD_BINARY PATCH OUT : what the attackers did, as a stand-in: take an old, genuine
# updater binary and add code to it. No compiler, no build: the output is the old file with the
# patch text appended. The patch is a text line and does nothing.
set -eu
mkdir -p "$(dirname "$3")"
cat "$1" "$2" > "$3"
