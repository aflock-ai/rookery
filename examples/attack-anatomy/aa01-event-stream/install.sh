#!/bin/sh
# install.sh TGZ DIR : a tiny stand-in for an app build that depends on event-stream. It unpacks the
# release and, if the release lists the flatmap-stream stand-in as a dependency, loads that
# dependency's minified file (which only writes $DIR/MARKER.txt). It never touches the network and
# never runs anything outside this example tree.
set -eu
tgz=$1 dir=$2 here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$dir"
tar -xzf "$tgz" -C "$dir"
if grep -q '"flatmap-stream-standin"' "$dir/package.json"; then
  echo "install: $(basename "$tgz") depends on flatmap-stream-standin; loading its minified file"
  ( cd "$here/src/dropper" && MARKER="$dir/MARKER.txt" sh index.min.sh )
else
  echo "install: $(basename "$tgz") adds no new dependency"
fi
