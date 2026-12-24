//go:build !windows

package radius

import "os"

// syncDir flushes directory metadata entries on POSIX filesystems so renames and unlinks
// survive sudden power loss or kernel crashes.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	sErr := d.Sync()
	cErr := d.Close()
	if sErr != nil {
		return sErr
	}
	return cErr
}
