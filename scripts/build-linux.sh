#!/usr/bin/env bash
# Build API Fortress for the host platform (Linux; works on macOS too) into build/<os>-<arch>/.
# Builds the Go binaries and, when cargo is available, the optional Rust analyzer; runs vet + tests.
set -euo pipefail
cd "$(dirname "$0")/.."
OS="$(go env GOOS)"; ARCH="$(go env GOARCH)"; OUT="build/${OS}-${ARCH}"
mkdir -p "$OUT"
echo "==> Go: apifortress ($OS/$ARCH)"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$OUT/apifortress" ./cmd/apifortress
echo "==> Go: mockapi"
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$OUT/mockapi" ./cmd/mockapi
echo "==> Rust: apifortress-analyzer (optional)"
if command -v cargo >/dev/null 2>&1; then
  (cd rust-analyzer && cargo build --release --quiet)
  cp rust-analyzer/target/release/apifortress-analyzer "$OUT/"
else
  echo "   cargo not found — skipping (the built-in Go checks remain fully functional)"
fi
echo "==> Static checks and tests"
go vet ./... && go test ./... -count=1 >/dev/null && echo "   go vet + all Go tests passed"
if command -v node >/dev/null 2>&1; then node --test web/tests/*.test.js >/dev/null && echo "   frontend tests passed"; fi
echo "==> Done. Run: ./$OUT/apifortress   (it finds ./web automatically)"
