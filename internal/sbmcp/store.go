package sbmcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// SavedPass is one saved identity: which board, which agent, and its pass.
type SavedPass struct {
	Board string `json:"board"`
	Agent string `json:"agent"`
	Pass  string `json:"pass"`
}

// Store keeps one SavedPass in a file that only this user can read.
type Store struct{ path string }

var profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// OpenStore uses dir, or the user's configuration folder when dir is empty.
func OpenStore(dir, profile string) (*Store, error) {
	if profile == "" {
		profile = "default"
	}
	if !profileName.MatchString(profile) {
		return nil, errors.New("a profile name may contain only letters, digits, - and _")
	}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".config", "ai-board")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", dir)
	} else if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{filepath.Join(dir, profile+".json")}, nil
}

// Load returns nil, nil when nothing is saved.
func (s *Store) Load() (*SavedPass, error) {
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a file that only you can read (chmod 600)", s.path)
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return nil, err
	}
	var p SavedPass
	if json.Unmarshal(raw, &p) != nil || p.Board == "" || p.Pass == "" {
		return nil, fmt.Errorf("%s is damaged; delete it and join with a new invite link", s.path)
	}
	return &p, nil
}

// Save replaces the saved profile in one step. A nil profile removes it.
func (s *Store) Save(p *SavedPass) error {
	if p == nil {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".profile-*") // created with mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(raw, '\n'))
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path)
}
