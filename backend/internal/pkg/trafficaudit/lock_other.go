//go:build !(linux || darwin || freebsd)

package trafficaudit

import (
	"errors"
	"os"
)

var errFileLocked = errors.New("traffic audit file is locked by another process")

func tryLockOpenFile(*os.File) error {
	return nil
}

func canClaimFile(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
