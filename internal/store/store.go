// Package store is the relay's only persistence: JSON documents in files, always encrypted
// (see package crypt). No database.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sijba-it/klopf/internal/crypt"
)

var ErrNotFound = errors.New("not found")

var nameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

type Store struct {
	dir  string
	ring *crypt.Keyring
}

func Open(dir string, ring *crypt.Keyring) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir, ring: ring}, nil
}

func (s *Store) path(ns, name string) (string, []byte, error) {
	if !nameRE.MatchString(ns) || !nameRE.MatchString(name) || name == "." || name == ".." {
		return "", nil, fmt.Errorf("invalid name %q/%q", ns, name)
	}
	return filepath.Join(s.dir, ns, name+".enc"), []byte(ns + "/" + name), nil
}

// Put stores v (JSON) under ns/name, replacing any previous document atomically.
func (s *Store) Put(ns, name string, v any) error {
	p, aad, err := s.path(ns, name)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.write(p, plain, aad)
}

func (s *Store) write(p string, plain, aad []byte) error {
	sealed, err := s.ring.Seal(plain, aad)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(sealed); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Get loads ns/name into v.
func (s *Store) Get(ns, name string, v any) error {
	p, aad, err := s.path(ns, name)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	plain, _, err := s.ring.Open(data, aad)
	if err != nil {
		return fmt.Errorf("%s/%s: %w", ns, name, err)
	}
	return json.Unmarshal(plain, v)
}

func (s *Store) Delete(ns, name string) error {
	p, _, err := s.path(ns, name)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// List returns the document names in a namespace.
func (s *Store) List(ns string) ([]string, error) {
	if !nameRE.MatchString(ns) {
		return nil, fmt.Errorf("invalid namespace %q", ns)
	}
	ents, err := os.ReadDir(filepath.Join(s.dir, ns))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if n, ok := strings.CutSuffix(e.Name(), ".enc"); ok && !e.IsDir() {
			out = append(out, n)
		}
	}
	return out, nil
}

// Reencrypt rewrites every document that was not sealed with the active key/algorithm.
// It stops at the first document it cannot read, so a missing old key is noticed before
// that key is dropped from the configuration.
func (s *Store) Reencrypt() (rewritten, total int, err error) {
	nss, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, 0, err
	}
	for _, ns := range nss {
		if !ns.IsDir() {
			continue
		}
		names, err := s.List(ns.Name())
		if err != nil {
			return rewritten, total, err
		}
		for _, name := range names {
			total++
			p, aad, err := s.path(ns.Name(), name)
			if err != nil {
				return rewritten, total, err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return rewritten, total, err
			}
			plain, stale, err := s.ring.Open(data, aad)
			if err != nil {
				return rewritten, total, fmt.Errorf("%s/%s: %w", ns.Name(), name, err)
			}
			if !stale {
				continue
			}
			if err := s.write(p, plain, aad); err != nil {
				return rewritten, total, err
			}
			rewritten++
		}
	}
	return rewritten, total, nil
}
