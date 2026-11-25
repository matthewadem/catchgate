#!/usr/bin/env bash
# CatchGate Stage 3 — full sandboxed install: canaries -> strace -> offline install.
# Usage: ./scripts/run_install.sh <path-to-tarball>
#   ./scripts/run_install.sh corpus/benign/left-pad-1.3.0.tgz
set -euo pipefail

TARBALL="${1:?usage: run_install.sh <path-to-tarball>}"
[ -f "$TARBALL" ] || { echo "[catchgate] tarball not found: $TARBALL"; exit 1; }

# trace name from the tarball filename: left-pad-1.3.0.tgz -> left-pad-1.3.0.trace
NAME="$(basename "$TARBALL" .tgz)"
mkdir -p traces

# repo root, so the script works no matter where you call it from
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "$TARBALL" in /*) SRC="$TARBALL" ;; *) SRC="$ROOT/$TARBALL" ;; esac

echo "[catchgate] building sandbox image..."
docker build -t catchgate-sandbox "$ROOT/docker" >/dev/null

CACHE_MOUNT=""
CACHE_FLAGS=""
if [ -d "$ROOT/corpus/npm-cache" ]; then
  CACHE_MOUNT="-v $ROOT/corpus/npm-cache:/npmcache"
  CACHE_FLAGS="--offline --cache /npmcache"
fi

# Observation window. Inside the container, `timeout -k` stops the install after
# INSTALL_CAP seconds and kills strace 5 s later if it has not exited (it can
# hang while detaching from a package that spawned many background processes).
# Outside, a wall-clock cap kills the container whatever is stuck, so every
# package gets the same window. Either case is listed in traces/capped.txt.
INSTALL_CAP=90
WALL_CAP=150

echo "[catchgate] installing ${TARBALL} -> traces/${NAME}.trace ..."
CNAME="catchgate-$(printf '%s' "$NAME" | tr -c 'A-Za-z0-9._-' '-')-$$"
docker run --rm --name "$CNAME" --network none \
  -v "$ROOT/traces:/traces" \
  -v "$SRC:/pkg.tgz:ro" \
  -v "$ROOT/scripts/plant_canaries.sh:/home/devuser/plant.sh:ro" \
  $CACHE_MOUNT \
  catchgate-sandbox \
  bash -c "bash ~/plant.sh \$HOME && cd ~/project && timeout -k 5 ${INSTALL_CAP} strace -f -o /traces/${NAME}.trace npm install --no-audit --no-fund $CACHE_FLAGS /pkg.tgz" &
DOCKER_PID=$!

CAPPED=""
for ((t = 0; t < WALL_CAP; t++)); do
  kill -0 "$DOCKER_PID" 2>/dev/null || break
  sleep 1
done
if kill -0 "$DOCKER_PID" 2>/dev/null; then
  docker kill "$CNAME" >/dev/null 2>&1 || true
  CAPPED="wall-clock ${WALL_CAP}s, container killed"
fi
RC=0
wait "$DOCKER_PID" || RC=$?
if [ -z "$CAPPED" ]; then
  case "$RC" in
    124 | 137) CAPPED="install ${INSTALL_CAP}s (exit $RC)" ;;
  esac
fi
if [ -n "$CAPPED" ]; then
  echo "$(date +%FT%T) ${NAME} ${CAPPED}" >> "$ROOT/traces/capped.txt"
  echo "[catchgate] ${NAME}: capped at ${CAPPED}; the trace is partial"
fi
[ "$RC" -eq 0 ] || exit "$RC"

echo "[catchgate] done -> traces/${NAME}.trace"