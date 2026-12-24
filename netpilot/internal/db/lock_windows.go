//go:build windows

package db

import "os"

// On Windows, cross-process advisory flock is a no-op; intra-process serialization is
// enforced by the channel-based directory mutex in WithDirLock / WithDirLockContext.
func lockFile(_ *os.File) error {
	return nil
}

func tryLockFile(_ *os.File) (bool, error) {
	return true, nil
}

func unlockFile(_ *os.File) error {
	return nil
}
