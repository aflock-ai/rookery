#!/usr/bin/env bash
# docker.sh [run|check|refresh] : run this example in a clean Linux container.
#   run      ./run.sh, evidence in ./out                  (default)
#   check    ./check.sh against expected/
#   refresh  OUT=expected ./run.sh   (rewrites expected/; review the diff before committing)
# Builds cilock from this tree for the container's architecture, unless CILOCK_BIN points at a
# prebuilt Linux binary. The container gets no network (--network none) after the image is built.
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$HERE/../../../../.." && pwd)
MODE=${1:-run}
IMAGE=attack-anatomy-$(basename "$HERE")
ARCH=$(docker info --format '{{.Architecture}}')
case $ARCH in aarch64|arm64) GOARCH=arm64 ;; *) GOARCH=amd64 ;; esac

BIN_DIR=$(mktemp -d)
trap 'rm -rf "$BIN_DIR"' EXIT
if [ -n "${CILOCK_BIN:-}" ]; then
  cp "$CILOCK_BIN" "$BIN_DIR/cilock"
else
  echo ">> building cilock (linux/$GOARCH) from $REPO_ROOT"
  GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH \
    go -C "$REPO_ROOT/subtrees/rookery/cilock" build -trimpath -o "$BIN_DIR/cilock" ./cmd/cilock
fi
chmod +x "$BIN_DIR/cilock"
docker build -q -t "$IMAGE" "$HERE" > /dev/null

case $MODE in
  run)     CMD='./run.sh' ;;
  check)   CMD='./check.sh' ;;
  refresh) CMD='OUT=expected ./run.sh' ;;
  *) echo "usage: $0 [run|check|refresh]" >&2; exit 2 ;;
esac
docker run --rm --network none -v "$HERE:/example" -w /example -v "$BIN_DIR/cilock:/usr/local/bin/cilock:ro" \
  -e CILOCK_SKIP_VERSION_CHECK=1 "$IMAGE" bash -c "$CMD"
