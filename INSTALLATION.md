# Installation

Repository: **https://github.com/SanwalBhatti2904/api-fortress**

## Get the code

```bash
git clone https://github.com/SanwalBhatti2904/api-fortress.git
cd api-fortress
```

Or download a release ZIP (it contains the source plus prebuilt binaries in `build/<os>-<arch>/`; see
*Binary release* below). Updating a clone later: `git pull`, then rebuild.

## Prerequisites

- Go ≥ 1.24.4 (the `go` directive in `go.mod`; tested with 1.24.13). Distribution
  packages are often older — Ubuntu 24.04's `golang-go` is 1.22 and will **not**
  build this project; use the official installer, `brew`, or let a newer Go
  download the toolchain automatically.
- Rust, only if you want the optional analyzer (tested with 1.89.0; edition 2021)
- A modern browser for the dashboard
- Optional, for the browser end-to-end test only: Node.js ≥ 20 and the
  `playwright` npm package with Chromium (a development tool; not needed to run the app)

Runtime: a 4 GB RAM machine is sufficient (default concurrency 4, SQLite
storage, capped response bodies).

## Binary release (Linux x86_64)

Unpack `API-Fortress-v1.1.zip`. `build/<os>-<arch>/` holds the binaries:
`build/linux-amd64/` has `apifortress`, `apifortress-analyzer` and `mockapi`;
the Windows and macOS folders have the Go binaries only. Run
`./build/linux-amd64/apifortress` — it looks for `web/` next to itself and up to
two directories above (or pass `-web <dir>`), and for the analyzer next to itself.

## Dependency installation

**Debian/Ubuntu**: `sudo apt install golang-go rustc cargo`
**Arch**: `sudo pacman -S go rust`
**macOS**: `brew install go rust`
**Windows**: winget: `winget install GoLang.Go Rustlang.Rustup` (or installers)

## Build instructions

### Go components
```bash
go build -o build/linux-amd64/apifortress ./cmd/apifortress
go build -o build/linux-amd64/mockapi ./cmd/mockapi
go test ./...
```
No cgo required (pure-Go SQLite driver: modernc.org/sqlite). (The race detector
`go test -race` does need a C compiler.)

### Rust analyzer
```bash
cd rust-analyzer
cargo build --release
cp target/release/apifortress-analyzer ../build/linux-amd64/
cargo test
```
The app auto-detects the analyzer next to its binary, in `build/`, `bin/`,
the data dir, or on PATH. Without it, all features work via the Go engine.

### Full scripts
- Host platform (Linux/macOS): `./scripts/build-linux.sh` → `build/<os>-<arch>/`
  (builds Go binaries, the Rust analyzer if `cargo` exists, runs vet + tests)
- Cross-compile from Linux/macOS: `./scripts/build-all.sh` → `build/windows-amd64/`,
  `build/darwin-amd64/`, `build/darwin-arm64/` (+ `build/SHA256SUMS`)
- Windows PowerShell: `.\scripts\build-windows.ps1` → `build\windows-amd64\`
- Verify a build: `scripts/smoke.sh`, `scripts/perf_smoke.sh`, `scripts/e2e.sh`
  (see USAGE.md §14)

## Platform compatibility matrix

| Platform | Go app + mock | Rust analyzer | Status for v1.1.0 |
| --- | --- | --- | --- |
| Linux x86_64 (Ubuntu 24.04 sandbox, Go 1.24.13, Rust 1.89.0) | ✅ | ✅ | **Built and tested**: Go unit/integration tests (also under `-race`), Rust tests, Node tests, `smoke.sh`, `perf_smoke.sh`, `e2e.sh` (headless Chromium), `test_authz_live.sh`, and `smoke.ps1` under PowerShell 7.7 |
| Windows 10/11 x64 | cross-compiled (`GOOS=windows`) | not built (Go fallback) | **Built, not tested** — the `.exe` files were never executed; `smoke.ps1` was only run on Linux (PowerShell 7), not on Windows or Windows PowerShell 5.1 |
| macOS Intel (`darwin/amd64`) | cross-compiled | not built (Go fallback) | **Built, not tested** |
| macOS Apple Silicon (`darwin/arm64`) | cross-compiled | not built (Go fallback) | **Built, not tested** |
| Linux arm64 | not built | not built | Expected to build (pure Go); untested |

The cross-compiled binaries were only checked with `file` (correct executable
format). The Rust analyzer ships for Linux x86_64 only; elsewhere the app uses
its built-in Go analysis, which implements the same rules (the sidebar footer
shows `Rust analyzer: active` or `Go fallback`).

## First run (from a clone)

```bash
./scripts/build-linux.sh                    # Go binaries (+ Rust analyzer if cargo exists), vet, tests
./build/linux-amd64/mockapi &               # optional safe test target on 127.0.0.1:9319
./build/linux-amd64/apifortress             # dashboard at http://127.0.0.1:8421
```

The app finds `web/`, `sys.config.json` and the analyzer by itself; use `-web`, `-sysconfig`, `-analyzer`,
`-addr` and `-data` to override (`apifortress -h` lists everything). `go install` is **not** enough on its own
because the dashboard files in `web/` must be present — clone the repository or use the release ZIP.

Verify the installation: `bash scripts/smoke.sh` (see USAGE.md §14).

## Configuration: sys.config.json (local test mode)

`sys.config.json` in the project root is read **once at startup**. It ships with local test mode **off**:

```json
{ "local_test_mode": false, "direct_scan_only_ui": true }
```

To let a team test completely locally (Direct Scan page, loopback addresses only, no authorization or
confirmation prompts) copy the example over it and restart:

```bash
cp config/sys.config.local-test.example.json sys.config.json     # Windows: copy config\sys.config.local-test.example.json sys.config.json
./build/linux-amd64/apifortress
```

Rules to know: the app **refuses to start** with local test mode on unless `-addr` is a loopback address (the default
`127.0.0.1:8421` is); an invalid or misspelled file is a startup error, not silently ignored; the file is searched
as `-sysconfig`, `$APIFORTRESS_SYSCONFIG`, `./`, next to the binary and up to two folders above. Full description:
USAGE.md §0. Do not commit a `sys.config.json` that turns the mode on.

## Data locations

- Linux: `~/.local/share/apifortress/`
- macOS: `~/Library/Application Support/APIFortress/`
- Windows: `%LOCALAPPDATA%\APIFortress\`

Override with `-data <dir>`.
