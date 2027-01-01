# Installation

Repository: <https://github.com/SanwalBhatti2904/api-fortress>

## 1. Get the source

```bash
git clone https://github.com/SanwalBhatti2904/api-fortress.git
cd api-fortress
```

You can also download the repository source archive from GitHub. If you use a source archive, it will not contain your local data or a previously built application unless those files are separately included in a release asset.

## 2. Requirements

| Component | Requirement |
|---|---|
| Go | `1.24.4` or newer (`go.mod` declares `go 1.24.4`) |
| Rust | Optional for the Go fallback; install Rust/Cargo to build the analyzer |
| Browser | Current Chromium, Firefox or Firefox-based browser |
| Node.js | Optional; used for frontend tests and browser E2E tooling |
| Playwright + browser | Optional; required by browser E2E scripts |

The application uses a pure-Go SQLite driver, so the normal Go build does not require CGO. The Go race detector may require a C compiler.

## 3. Install toolchains

Use the official installers or your distribution's supported packages. Check versions after installation:

```bash
go version
rustc --version
cargo --version
node --version
```

Ensure Go is at least 1.24.4. Distribution repositories may provide an older Go release.

## 4. Build on Linux

The repository's native build script is:

```bash
./scripts/build-linux.sh
```

It builds the Go application and mock API for the host platform and may build the Rust analyzer when Cargo is available. Check the script output for the exact output directory.

Manual Go build:

```bash
mkdir -p build/linux-amd64
go build -o build/linux-amd64/apifortress ./cmd/apifortress
go build -o build/linux-amd64/mockapi ./cmd/mockapi
```

Manual Rust analyzer build:

```bash
cd rust-analyzer
cargo build --release
cargo test
mkdir -p ../build/linux-amd64
cp target/release/apifortress-analyzer ../build/linux-amd64/
cd ..
```

The application can use the Go analyzer fallback when the Rust executable is unavailable.

## 5. Cross-platform build scripts

The repository includes build workflows for other operating systems:

```bash
# Cross-compile supported targets from Linux/macOS (see script for exact target list).
./scripts/build-all.sh
```

On Windows PowerShell:

```powershell
.\scripts\build-windows.ps1
```

The cross-platform artifacts are **build outputs, not proof of native runtime compatibility**. Windows and macOS binaries must be executed and tested on their respective operating systems before being described as verified. The Rust analyzer is not currently claimed as a verified Windows/macOS component.

## 6. Platform verification matrix

| Target | Build artifact | Native runtime status |
|---|---|---|
| Linux x86_64 Go app | Native build completed in Kali Linux | `go test ./...`, `go vet ./...` and `go build` passed in the maintainer's reported environment |
| Linux x86_64 Rust analyzer | `cargo check` passed in the maintainer's reported environment | Full `cargo test` and runtime integration remain separate checks |
| Windows x86_64 Go app | Cross-compiled artifact produced by the build workflow | Not yet verified on Windows |
| macOS Intel Go app | Cross-compiled artifact produced by the build workflow | Not yet verified on macOS Intel |
| macOS Apple Silicon Go app | Cross-compiled artifact produced by the build workflow | Not yet verified on Apple Silicon |
| Windows/macOS Rust analyzer | Not part of the current verified artifact set | Not verified |

Please submit native test results using the template in [TESTING.md](TESTING.md).

## 7. First run

After building, start the optional mock API in one terminal:

```bash
./build/linux-amd64/mockapi
```

Start the application in another terminal:

```bash
./build/linux-amd64/apifortress
```

Open <http://127.0.0.1:8421>. The mock API is a deliberately vulnerable local fixture intended for safe practice; it is not a production service.

If the output directory is different on your system, adjust the paths accordingly. Run `./build/linux-amd64/apifortress -h` to inspect supported command-line flags.

## 8. Configuration and local test mode

`sys.config.json` is a local startup configuration file. The repository's normal configuration should keep:

```json
{
  "local_test_mode": false,
  "direct_scan_only_ui": true
}
```

To enable local test mode on your own machine:

```bash
cp config/sys.config.local-test.example.json sys.config.json
```

Then restart the application. The example enables Direct Scan for loopback addresses only. The application refuses to start in local test mode if its bind address is not loopback.

Do not commit `sys.config.json`, especially with local test mode enabled. The example under `config/` is intended to be committed and shared.

## 9. Data locations

Default application data locations:

- Linux: `~/.local/share/apifortress/`
- macOS: `~/Library/Application Support/APIFortress/`
- Windows: `%LOCALAPPDATA%\APIFortress\`

Use the `-data` flag to override the data directory. Back up local data securely; it may contain security findings and encrypted credentials.

## 10. Troubleshooting

- **Go version too old:** install Go 1.24.4 or newer and re-check `go version`.
- **Rust analyzer missing:** build it with Cargo or use the Go fallback.
- **Port already in use:** select another loopback address/port with `-addr`.
- **Local test mode refuses to start:** confirm `-addr` is loopback and the JSON config is valid.
- **Dashboard files not found:** run from the repository or use the supported `-web` flag to point to the `web/` directory.
