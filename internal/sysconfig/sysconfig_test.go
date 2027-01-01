package sysconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsAreOff(t *testing.T) {
	c, err := Load("")
	if err != nil || c.LocalTestMode || c.DirectScanOnly() {
		t.Fatalf("defaults must be off: %+v %v", c, err)
	}
}

func TestLoadValid(t *testing.T) {
	c, err := Load(write(t, `{"_readme":"x","local_test_mode":true}`))
	if err != nil || !c.LocalTestMode || !c.DirectScanOnly() {
		t.Fatalf("local mode should default to direct-scan-only UI: %+v %v", c, err)
	}
	c, _ = Load(write(t, `{"local_test_mode":true,"direct_scan_only_ui":false}`))
	if !c.LocalTestMode || c.DirectScanOnly() {
		t.Fatalf("direct_scan_only_ui=false must keep the full UI: %+v", c)
	}
	c, _ = Load(write(t, `{"local_test_mode":false,"direct_scan_only_ui":true}`))
	if c.DirectScanOnly() {
		t.Fatal("the restricted UI must never be active when local_test_mode is off")
	}
}

func TestLoadIsStrict(t *testing.T) {
	for name, body := range map[string]string{
		"typo in key":      `{"local_test_mod":true}`,
		"string not bool":  `{"local_test_mode":"true"}`,
		"truthy number":    `{"local_test_mode":1}`,
		"not json":         `local_test_mode = true`,
		"trailing garbage": `{"local_test_mode":false} {"local_test_mode":true}`,
		"empty":            ``,
		"array":            `[true]`,
	} {
		if _, err := Load(write(t, body)); err == nil {
			t.Errorf("%s: expected an error, got none", name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("an explicitly named missing file must be an error")
	}
	if _, err := Load(write(t, `{"local_test_mode":false,"_readme":"`+strings.Repeat("a", maxSize)+`"}`)); err == nil {
		t.Error("oversized file must be rejected")
	}
}

func TestFindOrder(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "build", "linux-amd64")
	os.MkdirAll(bin, 0o755)
	t.Setenv(EnvVar, "")
	if got := Find("", bin, t.TempDir()); got != "" {
		t.Fatalf("nothing exists yet, got %q", got)
	}
	cfg := filepath.Join(root, FileName)
	os.WriteFile(cfg, []byte(`{}`), 0o600)
	if got := Find("", bin, t.TempDir()); got != filepath.Join(bin, "..", "..", FileName) {
		t.Fatalf("project-root file should be found from build/<os>-<arch>: %q", got)
	}
	if got := Find("/explicit.json", bin, root); got != "/explicit.json" {
		t.Fatalf("explicit path wins: %q", got)
	}
	t.Setenv(EnvVar, "/from-env.json")
	if got := Find("", bin, root); got != "/from-env.json" {
		t.Fatalf("env var beats search: %q", got)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	yes := []string{"localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "::1", "[::1]", "::ffff:127.0.0.1"}
	no := []string{"", "example.com", "127.0.0.1.evil.com", "localhost.evil.com", "foo.localhost", "10.0.0.5", "192.168.1.1",
		"169.254.169.254", "0.0.0.0", "::", "8.8.8.8", "127.0.0.1@evil.com", "localhost:80", "2130706433", "0x7f000001", "127.0.0.1 "}
	for _, h := range yes {
		if !IsLoopbackHost(h) {
			t.Errorf("%q should be loopback", h)
		}
	}
	for _, h := range no {
		if h == "127.0.0.1 " {
			continue // surrounding whitespace is trimmed, so this is the loopback address
		}
		if IsLoopbackHost(h) {
			t.Errorf("%q must NOT be treated as loopback", h)
		}
	}
}

func TestValidateBind(t *testing.T) {
	on := Config{LocalTestMode: true}
	for _, ok := range []string{"127.0.0.1:8421", "localhost:8421", "[::1]:8421"} {
		if err := ValidateBind(on, ok); err != nil {
			t.Errorf("%s should be allowed: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:8421", ":8421", "192.168.1.20:8421", "[::]:8421", "example.com:80", "nonsense"} {
		if err := ValidateBind(on, bad); err == nil {
			t.Errorf("%s must be refused in local test mode", bad)
		}
	}
	if err := ValidateBind(Config{}, "0.0.0.0:8421"); err != nil {
		t.Errorf("non-loopback bind is the user's choice when local test mode is off: %v", err)
	}
}

// The configuration files that ship with the project must be valid, and the
// default sys.config.json must have local test mode OFF: enabling it is an
// explicit decision of whoever runs the tool.
func TestShippedConfigs(t *testing.T) {
	def, err := Load(filepath.Join("..", "..", FileName))
	if err != nil {
		t.Fatalf("shipped %s is invalid: %v", FileName, err)
	}
	if def.LocalTestMode || def.DirectScanOnly() {
		t.Fatal("the shipped sys.config.json must have local_test_mode=false")
	}
	ex, err := Load(filepath.Join("..", "..", "config", "sys.config.local-test.example.json"))
	if err != nil {
		t.Fatalf("local-test example config is invalid: %v", err)
	}
	if !ex.LocalTestMode || !ex.DirectScanOnly() {
		t.Fatalf("the example must turn local test mode on: %+v", ex)
	}
}
