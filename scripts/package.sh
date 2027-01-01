#!/usr/bin/env bash
# Package the source tree and build outputs into API-Fortress-v<version>.zip (single top-level folder).
#   scripts/package.sh [version] [output-dir]
# Excludes: rust-analyzer/target, node_modules, .git, test artefacts (e2e-out), Go module caches,
# SQLite/temp files, older ZIPs. Run scripts/build-linux.sh and scripts/build-all.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${1:-1.2}"; OUTDIR="$(cd "${2:-..}" && pwd)"; NAME="API-Fortress-v${VER}"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME"
tar --exclude='./rust-analyzer/target' --exclude='./node_modules' --exclude='*/node_modules' --exclude='./.git' \
    --exclude='./e2e-out' --exclude='./e2e-local-out' --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm' --exclude='*.db-journal' \
    --exclude='*.zip' --exclude='*.tmp' --exclude='__pycache__' --exclude='*.pyc' --exclude='.DS_Store' \
    --exclude='./pkg' --exclude='./.cache' -cf - . | tar -xf - -C "$STAGE/$NAME"
[ -x "$STAGE/$NAME/build/linux-amd64/apifortress" ] || { echo "build outputs missing: run scripts/build-linux.sh first"; exit 1; }
rm -f "$OUTDIR/$NAME.zip"
(cd "$STAGE" && zip -q -r -X "$OUTDIR/$NAME.zip" "$NAME")
echo "created $OUTDIR/$NAME.zip ($(du -h "$OUTDIR/$NAME.zip" | cut -f1))"
