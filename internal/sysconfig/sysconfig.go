// Package sysconfig loads sys.config.json, the startup-only configuration file
// that controls LOCAL TEST MODE.
//
// Local test mode exists so a team can try API Fortress completely locally
// without first creating a project, authorizing a target and confirming an
// active scan. It relaxes that *workflow* only for loopback addresses; it never
// relaxes the HTTP safety rules (GET/HEAD/OPTIONS only, cloud-metadata always
// blocked, redirects re-validated). The file is read once at startup: nothing in
// the dashboard or the API can turn the mode on.
package sysconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// FileName is the default name searched for.
const FileName = "sys.config.json"

// EnvVar can point at a config file instead of the default search.
const EnvVar = "APIFORTRESS_SYSCONFIG"

const maxSize = 64 << 10

// Config is the content of sys.config.json.
type Config struct {
	// Readme is free text for humans editing the file.
	Readme string `json:"_readme,omitempty"`
	// LocalTestMode enables loopback-only direct scans without project setup,
	// target authorization or the active-scan confirmation dialog.
	LocalTestMode bool `json:"local_test_mode"`
	// DirectScanOnlyUI reduces the dashboard to the direct-scan flow (plus
	// results, history and settings). Default true when LocalTestMode is on.
	DirectScanOnlyUI *bool `json:"direct_scan_only_ui,omitempty"`

	// Path is the file the config came from ("" = built-in defaults).
	Path string `json:"-"`
}

// DirectScanOnly reports whether the restricted direct-scan dashboard is active.
func (c Config) DirectScanOnly() bool {
	return c.LocalTestMode && (c.DirectScanOnlyUI == nil || *c.DirectScanOnlyUI)
}

// Find returns the config file to use. Order: explicit path, $APIFORTRESS_SYSCONFIG,
// ./sys.config.json, then next to the executable and up to two levels above it
// (so build/<os>-<arch>/apifortress finds the file in the project root).
// It returns "" when none exists.
func Find(explicit, exeDir, cwd string) string {
	if explicit != "" {
		return explicit
	}
	if v := os.Getenv(EnvVar); v != "" {
		return v
	}
	var cands []string
	if cwd != "" {
		cands = append(cands, filepath.Join(cwd, FileName))
	}
	if exeDir != "" {
		cands = append(cands, filepath.Join(exeDir, FileName), filepath.Join(exeDir, "..", FileName), filepath.Join(exeDir, "..", "..", FileName))
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// Load reads and strictly validates a config file. An empty path yields the
// defaults (local test mode OFF). Unknown keys, bad JSON, oversized files and
// trailing data are errors: a typo in a security-relevant file must not be
// silently ignored.
func Load(path string) (Config, error) {
	if path == "" {
		return Config{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("sys config %s: %w", path, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return Config{}, fmt.Errorf("sys config %s: %w", path, err)
	}
	if len(raw) > maxSize {
		return Config{}, fmt.Errorf("sys config %s: larger than %d bytes", path, maxSize)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("sys config %s: %w", path, err)
	}
	if dec.More() {
		return Config{}, fmt.Errorf("sys config %s: unexpected data after the JSON object", path)
	}
	c.Path = path
	return c, nil
}

// IsLoopbackHost reports whether a bare host name (no port) is the literal name
// "localhost" or a loopback IP literal (127.0.0.0/8, ::1). Other names are
// refused even if they would resolve to loopback, because DNS is attacker-controlled.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateBind refuses to run local test mode on a non-loopback listen address.
// Direct scans make the *server* contact its own loopback services; exposing
// that to a network would turn it into a request relay.
func ValidateBind(c Config, addr string) error {
	if !c.LocalTestMode {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("local_test_mode: cannot parse -addr %q: %w", addr, err)
	}
	if !IsLoopbackHost(host) {
		return errors.New("local_test_mode requires -addr to be a loopback address such as 127.0.0.1:8421 (got " + addr + "); refusing to start")
	}
	return nil
}
