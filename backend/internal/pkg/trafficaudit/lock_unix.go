//go:build linux || darwin || freebsd

package trafficaudit

import (
	"errors"
	"os"
	"syscall"
)

var errFileLocked = errors.New("traffic audit file is locked by another process")

// tryLockOpenFile acquires a non-blocking exclusive flock on f. The kernel
// releases the lock automatically when f is closed or the process exits.
func tryLockOpenFile(f *os.File) error {
	if f == nil {
		return nil
	}
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return errFileLocked
		}
		return err
	}
	return nil
}

// canClaimFile reports whether path is unlocked and therefore safe to rename
// for compression (i.e. not held open by an overlapping blue-green worker).
func canClaimFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if err := tryLockOpenFile(f); err != nil {
		return false
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return true
}
