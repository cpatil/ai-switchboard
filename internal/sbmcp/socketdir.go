package sbmcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func DefaultSocketDir() string {
	return fmt.Sprintf("/tmp/sb-mcpd-%d", os.Getuid())
}

// EnsureSocketDir creates dir (0700) if missing and strictly lstats it (#839):
// rejects symlinks, non-directories, wrong UID owner, or mode != 0700.
func EnsureSocketDir(dir string, wantUID uint32) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.Mkdir(dir, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return fmt.Errorf("mkdir %s: %w", dir, mkErr)
		}
		fi, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("lstat %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink socket directory %s", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("socket directory path %s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot inspect UID ownership of %s", dir)
	}
	if st.Uid != wantUID {
		return fmt.Errorf("socket directory %s owned by UID %d, want UID %d", dir, st.Uid, wantUID)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("socket directory %s has mode %#o, want 0700", dir, fi.Mode().Perm())
	}
	return nil
}

// AcquireFlock opens lockPath (0600) inside the verified 0700 socket dir and acquires an
// exclusive flock so concurrent daemon/shim startups serialize cleanly (#846 §1).
func AcquireFlock(sockDir, name string, nonBlocking bool) (*os.File, error) {
	if err := EnsureSocketDir(sockDir, uint32(os.Getuid())); err != nil {
		return nil, err
	}
	p := filepath.Join(sockDir, name)
	fi, err := os.Lstat(p)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink lock file %s", p)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if nonBlocking {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
