// Package crypt is the encryption-at-rest layer: every byte the relay puts on disk goes through
// a Keyring. Algorithms are pluggable (Register) and a file records which algorithm and key
// sealed it, so the active algorithm/key can be changed and the store re-encrypted.
package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Algorithm is an AEAD factory: key bytes -> cipher.AEAD.
type Algorithm struct {
	Name    string
	KeySize int
	New     func(key []byte) (cipher.AEAD, error)
}

var algorithms = map[string]Algorithm{}

// Register adds an algorithm; call from init() to plug in another one.
func Register(a Algorithm) { algorithms[a.Name] = a }

func init() {
	Register(Algorithm{Name: "aes-256-gcm", KeySize: 32, New: func(k []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}})
	Register(Algorithm{Name: "xchacha20-poly1305", KeySize: chacha20poly1305.KeySize,
		New: func(k []byte) (cipher.AEAD, error) { return chacha20poly1305.NewX(k) }})
}

// Algorithms lists the registered algorithm names.
func Algorithms() []string {
	var out []string
	for n := range algorithms {
		out = append(out, n)
	}
	return out
}

// Key is one named key bound to an algorithm.
type Key struct {
	ID   string
	Alg  Algorithm
	aead cipher.AEAD
}

// Keyring holds the active key (used for writing) and any number of older keys (read-only).
type Keyring struct {
	active Key
	byID   map[string]Key
}

// ParseKeyring parses "kid:alg:base64key,kid2:alg2:base64key2". The first entry is active.
// Key IDs must be unique; the key length must match the algorithm.
func ParseKeyring(spec string) (*Keyring, error) {
	r := &Keyring{byID: map[string]Key{}}
	for i, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.SplitN(part, ":", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("key %d: want kid:alg:base64key", i+1)
		}
		alg, ok := algorithms[f[1]]
		if !ok {
			return nil, fmt.Errorf("key %q: unknown algorithm %q (have %v)", f[0], f[1], Algorithms())
		}
		raw, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil {
			return nil, fmt.Errorf("key %q: base64: %w", f[0], err)
		}
		if len(raw) != alg.KeySize {
			return nil, fmt.Errorf("key %q: %s needs %d bytes, got %d", f[0], alg.Name, alg.KeySize, len(raw))
		}
		aead, err := alg.New(raw)
		if err != nil {
			return nil, fmt.Errorf("key %q: %w", f[0], err)
		}
		if _, dup := r.byID[f[0]]; dup {
			return nil, fmt.Errorf("duplicate key id %q", f[0])
		}
		k := Key{ID: f[0], Alg: alg, aead: aead}
		r.byID[k.ID] = k
		if len(r.byID) == 1 {
			r.active = k
		}
	}
	if len(r.byID) == 0 {
		return nil, errors.New("no keys configured")
	}
	return r, nil
}

// GenerateKey returns a fresh "kid:alg:base64" entry.
func GenerateKey(kid, alg string) (string, error) {
	a, ok := algorithms[alg]
	if !ok {
		return "", fmt.Errorf("unknown algorithm %q", alg)
	}
	b := make([]byte, a.KeySize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return kid + ":" + alg + ":" + base64.StdEncoding.EncodeToString(b), nil
}

type envelope struct {
	V   int    `json:"v"`
	Alg string `json:"alg"`
	KID string `json:"kid"`
	N   []byte `json:"n"`
	C   []byte `json:"c"`
}

// Seal encrypts with the active key. aad binds the ciphertext to its location (file path), so a
// file copied to another name does not decrypt.
func (r *Keyring) Seal(plain, aad []byte) ([]byte, error) {
	k := r.active
	n := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return json.Marshal(envelope{V: 1, Alg: k.Alg.Name, KID: k.ID, N: n, C: k.aead.Seal(nil, n, plain, aad)})
}

// Open decrypts with whichever key sealed the data. needsRewrite reports that it was not the
// active key/algorithm.
func (r *Keyring) Open(data, aad []byte) (plain []byte, needsRewrite bool, err error) {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil || e.V != 1 {
		return nil, false, errors.New("not an encrypted file (refusing to read plaintext)")
	}
	k, ok := r.byID[e.KID]
	if !ok {
		return nil, false, fmt.Errorf("key %q not in keyring", e.KID)
	}
	if k.Alg.Name != e.Alg {
		return nil, false, fmt.Errorf("key %q is %s but file says %s", e.KID, k.Alg.Name, e.Alg)
	}
	if len(e.N) != k.aead.NonceSize() {
		return nil, false, errors.New("bad nonce")
	}
	plain, err = k.aead.Open(nil, e.N, e.C, aad)
	if err != nil {
		return nil, false, errors.New("decryption failed (wrong key or tampered file)")
	}
	return plain, k.ID != r.active.ID || k.Alg.Name != r.active.Alg.Name, nil
}

// ActiveID is the key id used for new writes.
func (r *Keyring) ActiveID() string { return r.active.ID }
