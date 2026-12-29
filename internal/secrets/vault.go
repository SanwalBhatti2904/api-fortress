// Package secrets implements local encrypted credential storage.
// Values are encrypted with AES-256-GCM using a key derived from a local
// passphrase via scrypt; the passphrase never leaves the machine and is not
// stored. References (not values) are persisted in SQLite.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/scrypt"
)

// ErrNotFound is returned when a secret does not exist.
var ErrNotFound = errors.New("secret not found")

// ErrLocked is returned when no passphrase has been set for this session.
var ErrLocked = errors.New("secret store locked: set a passphrase first (POST /api/settings/passphrase)")

// Store keeps credentials in memory encrypted at rest on disk.
// The in-memory copy is also encrypted; decryption happens per use.
type Store struct {
	dir string

	mu        sync.Mutex
	gcm       cipher.AEAD
	encrypted map[string]string // ref -> base64(nonce|ciphertext)
}

// New creates a store rooted at dir (created if missing).
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, encrypted: map[string]string{}}
	return s, s.load()
}

// vaultPath is the on-disk encrypted blob.
func (s *Store) vaultPath() string { return filepath.Join(s.dir, "vault.bin") }

func (s *Store) load() error {
	data, err := os.ReadFile(s.vaultPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil // fresh vault
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	// Format: one entry per line "ref base64(nonce|ct)"
	s.encrypted = map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		s.encrypted[parts[0]] = parts[1]
	}
	return nil
}

func (s *Store) persist() error {
	var sb strings.Builder
	for ref, val := range s.encrypted {
		sb.WriteString(ref)
		sb.WriteString(" ")
		sb.WriteString(val)
		sb.WriteString("\n")
	}
	// write atomically with 0600
	tmp := s.vaultPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(sb.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.vaultPath())
}

// HasPassphrase reports whether a passphrase is active in this session.
func (s *Store) HasPassphrase() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gcm != nil
}

// VaultExists reports whether an on-disk vault exists.
func (s *Store) VaultExists() bool {
	_, err := os.Stat(s.vaultPath())
	return err == nil
}

// SetPassphrase derives the encryption key. When a vault already exists the
// passphrase must match (re-encryption verifies the first entry).
func (s *Store) SetPassphrase(pass string) error {
	if len(pass) < 8 {
		return fmt.Errorf("passphrase must be at least 8 characters")
	}
	key, err := scrypt.Key([]byte(pass), []byte("apifortress-vault-v1"), 32768, 8, 1, 32)
	if err != nil {
		return err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// If a vault exists, verify by decrypting one entry (re-encrypt check).
	if len(s.encrypted) > 0 {
		ref := firstKey(s.encrypted)
		if _, err := decrypt(gcm, s.encrypted[ref]); err != nil {
			return fmt.Errorf("passphrase does not match the existing vault")
		}
	}
	s.gcm = gcm
	return nil
}

// Lock drops the derived key from memory.
func (s *Store) Lock() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcm = nil
}

// Put encrypts and stores a value under ref.
func (s *Store) Put(ref, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gcm == nil {
		return ErrLocked
	}
	enc, err := encrypt(s.gcm, []byte(value))
	if err != nil {
		return err
	}
	s.encrypted[ref] = enc
	return s.persist()
}

// Get decrypts and returns the value under ref.
func (s *Store) Get(ref string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gcm == nil {
		return "", ErrLocked
	}
	enc, ok := s.encrypted[ref]
	if !ok {
		return "", ErrNotFound
	}
	b, err := decrypt(s.gcm, enc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Delete removes a secret.
func (s *Store) Delete(ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.encrypted[ref]; !ok {
		return ErrNotFound
	}
	delete(s.encrypted, ref)
	return s.persist()
}

// List returns the stored references (never values).
func (s *Store) List() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.encrypted))
	for k := range s.encrypted {
		out = append(out, k)
	}
	return out
}

// Count returns the number of stored secrets.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.encrypted)
}

// Wipe destroys the vault (used by "delete all data").
func (s *Store) Wipe() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.encrypted = map[string]string{}
	s.gcm = nil
	return os.Remove(s.vaultPath())
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func encrypt(gcm cipher.AEAD, plaintext []byte) (string, error) {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(append(nonce, ct...)), nil
}

func decrypt(gcm cipher.AEAD, enc string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, raw[:ns], raw[ns:], nil)
}

func firstKey(m map[string]string) string {
	for k := range m {
		return k
	}
	return ""
}
