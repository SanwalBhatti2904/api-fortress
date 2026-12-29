#!/usr/bin/env bash
# Cross-compile the pure-Go binaries (CGO disabled; SQLite is the pure-Go modernc driver) for:
#   windows/amd64, darwin/amd64, darwin/arm64   (+ the host platform via build-linux.sh)
# The Rust analyzer is built for the HOST only; on other platforms API Fortress uses its built-in Go analysis.
# NOTE: only the host platform's binaries can be executed here; cross-compiled outputs are "built, not tested".
set -euo pipefail
cd "$(dirname "$0")/.."
for target in windows/amd64 darwin/amd64 darwin/arm64; do
  os="${target%/*}"; arch="${target#*/}"; ext=""; [ "$os" = windows ] && ext=".exe"
  out="build/${os}-${arch}"; mkdir -p "$out"
  echo "==> $os/$arch"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$out/apifortress$ext" ./cmd/apifortress
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o "$out/mockapi$ext" ./cmd/mockapi
done
echo "==> checksums"
(cd build && find . -type f \( -name 'apifortress*' -o -name 'mockapi*' \) | sort | xargs sha256sum > SHA256SUMS)
cat build/SHA256SUMS
