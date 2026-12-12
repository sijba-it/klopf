package store_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sijba-it/klopf/internal/crypt"
	"github.com/sijba-it/klopf/internal/store"
)

func ring(t *testing.T, specs ...string) *crypt.Keyring {
	t.Helper()
	r, err := crypt.ParseKeyring(strings.Join(specs, ","))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEncryptedAtRestAndBoundToName(t *testing.T) {
	k1, _ := crypt.GenerateKey("k1", "aes-256-gcm")
	dir := t.TempDir()
	st, _ := store.Open(dir, ring(t, k1))
	if err := st.Put("ns", "a", map[string]any{"secret": "hunter2"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "ns", "a.enc"))
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("plaintext on disk")
	}
	// copying the file to another name must not decrypt (AAD = path)
	os.WriteFile(filepath.Join(dir, "ns", "b.enc"), raw, 0o600)
	var v map[string]any
	if err := st.Get("ns", "b", &v); err == nil {
		t.Fatal("file decrypted under another name")
	}
	if err := st.Get("ns", "a", &v); err != nil || v["secret"] != "hunter2" {
		t.Fatalf("%v %v", err, v)
	}
}

func TestRefusesPlaintextFile(t *testing.T) {
	k1, _ := crypt.GenerateKey("k1", "aes-256-gcm")
	dir := t.TempDir()
	st, _ := store.Open(dir, ring(t, k1))
	os.MkdirAll(filepath.Join(dir, "ns"), 0o700)
	os.WriteFile(filepath.Join(dir, "ns", "x.enc"), []byte(`{"secret":"x"}`), 0o600)
	var v map[string]any
	if err := st.Get("ns", "x", &v); err == nil {
		t.Fatal("read a plaintext file")
	}
}

func TestReencryptSwitchesKeyAndAlgorithm(t *testing.T) {
	old, _ := crypt.GenerateKey("old", "aes-256-gcm")
	dir := t.TempDir()
	st, _ := store.Open(dir, ring(t, old))
	for _, n := range []string{"a", "b", "c"} {
		st.Put("ns", n, map[string]any{"n": n})
	}
	nu, _ := crypt.GenerateKey("new", "xchacha20-poly1305")
	st2, _ := store.Open(dir, ring(t, nu, old)) // new active, old still readable
	var v map[string]any
	if err := st2.Get("ns", "a", &v); err != nil {
		t.Fatalf("old key must stay readable: %v", err)
	}
	n, total, err := st2.Reencrypt()
	if err != nil || n != 3 || total != 3 {
		t.Fatalf("reencrypt %d/%d %v", n, total, err)
	}
	if n, _, _ := st2.Reencrypt(); n != 0 {
		t.Fatalf("second run rewrote %d", n)
	}
	// now the old key can be dropped
	st3, _ := store.Open(dir, ring(t, nu))
	if err := st3.Get("ns", "b", &v); err != nil || v["n"] != "b" {
		t.Fatalf("after dropping old key: %v %v", err, v)
	}
}

func TestReencryptStopsIfOldKeyMissing(t *testing.T) {
	old, _ := crypt.GenerateKey("old", "aes-256-gcm")
	nu, _ := crypt.GenerateKey("new", "aes-256-gcm")
	dir := t.TempDir()
	st, _ := store.Open(dir, ring(t, old))
	st.Put("ns", "a", 1)
	st2, _ := store.Open(dir, ring(t, nu)) // forgot to keep the old key
	if _, _, err := st2.Reencrypt(); err == nil {
		t.Fatal("should fail loudly")
	}
}

func TestRejectsPathTricks(t *testing.T) {
	k1, _ := crypt.GenerateKey("k1", "aes-256-gcm")
	st, _ := store.Open(t.TempDir(), ring(t, k1))
	for _, n := range []string{"../x", "a/b", "..", ""} {
		if err := st.Put("ns", n, 1); err == nil {
			t.Errorf("accepted name %q", n)
		}
	}
}
