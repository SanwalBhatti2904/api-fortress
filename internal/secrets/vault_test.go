package secrets

import (
	"os"
	"strings"
	"testing"
)

var osReadFile = os.ReadFile

func TestVaultRoundTrip(t *testing.T) {
	dir := t.TempDir()
	v, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if v.HasPassphrase() {
		t.Error("fresh vault must be locked")
	}
	// Put before unlock fails
	if err := v.Put("ref1", "secret"); err != ErrLocked {
		t.Errorf("expected ErrLocked, got %v", err)
	}
	if err := v.SetPassphrase("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := v.Put("ref1", "super-secret-token"); err != nil {
		t.Fatal(err)
	}
	got, err := v.Get("ref1")
	if err != nil || got != "super-secret-token" {
		t.Fatalf("get = %q %v", got, err)
	}
	if _, err := v.Get("missing"); err != ErrNotFound {
		t.Errorf("expected ErrNotFound, got %v", err)
	}
	if v.Count() != 1 {
		t.Errorf("count = %d", v.Count())
	}
	// values never appear in List()
	for _, ref := range v.List() {
		if strings.Contains(ref, "super-secret-token") {
			t.Error("List leaked a value")
		}
	}
}

func TestVaultPersistsEncrypted(t *testing.T) {
	dir := t.TempDir()
	v, _ := New(dir)
	v.SetPassphrase("passphrase-123")
	v.Put("ref1", "plaintext-secret-value")

	// raw vault file must not contain the plaintext
	raw, err := readFile(dir + "/vault.bin")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "plaintext-secret-value") {
		t.Fatal("vault file contains plaintext secret!")
	}

	// reopen with the same passphrase: value survives
	v2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v2.SetPassphrase("passphrase-123"); err != nil {
		t.Fatal(err)
	}
	got, err := v2.Get("ref1")
	if err != nil || got != "plaintext-secret-value" {
		t.Fatalf("value did not survive reopen: %q %v", got, err)
	}
}

func TestVaultWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	v, _ := New(dir)
	v.SetPassphrase("right-passphrase")
	v.Put("ref1", "value")
	v.Lock()
	if v.HasPassphrase() {
		t.Error("Lock must drop the key")
	}
	v2, _ := New(dir)
	if err := v2.SetPassphrase("wrong-passphrase"); err == nil {
		t.Fatal("wrong passphrase must be rejected")
	}
}

func TestVaultShortPassphrase(t *testing.T) {
	v, _ := New(t.TempDir())
	if err := v.SetPassphrase("short"); err == nil {
		t.Error("short passphrase must be rejected")
	}
}

func TestVaultDeleteAndWipe(t *testing.T) {
	dir := t.TempDir()
	v, _ := New(dir)
	v.SetPassphrase("passphrase-123")
	v.Put("a", "1")
	v.Put("b", "2")
	if err := v.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if v.Count() != 1 {
		t.Errorf("count = %d", v.Count())
	}
	if err := v.Wipe(); err != nil {
		t.Fatal(err)
	}
	if v.Count() != 0 || v.VaultExists() {
		t.Error("wipe must remove everything")
	}
}

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
