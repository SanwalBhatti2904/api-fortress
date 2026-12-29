# Build API Fortress on Windows 10/11 x64 (PowerShell).
# Prerequisites: Go >= 1.22 (go.exe on PATH). Rust optional (analyzer).
# Windows is cross-compiled and NOT runtime-tested by the project author (v1.1 smoke.ps1 was executed on PowerShell 7 / Linux only).
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$Out = "build\windows-amd64"
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Write-Host "==> Go: apifortress.exe"
go build -trimpath -ldflags="-s -w" -o "$Out\apifortress.exe" .\cmd\apifortress
Write-Host "==> Go: mockapi.exe"
go build -trimpath -ldflags="-s -w" -o "$Out\mockapi.exe" .\cmd\mockapi
Write-Host "==> Rust: apifortress-analyzer.exe (optional)"
if (Get-Command cargo -ErrorAction SilentlyContinue) {
  Push-Location rust-analyzer
  cargo build --release --quiet
  Pop-Location
  Copy-Item rust-analyzer\target\release\apifortress-analyzer.exe $Out\
} else {
  Write-Host "   cargo not found - skipping (Go fallback remains fully functional)"
}
Write-Host "==> Tests: Go"
go test ./... | Out-Null
Write-Host "   all Go tests passed"
Write-Host "==> Done. Run .\$Out\apifortress.exe (it finds .\web automatically)"
Write-Host "==> macOS build: install Go+Rust via brew, run scripts/build-linux.sh"
