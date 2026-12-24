//go:build windows

package radius

// syncDir is a no-op on Windows (NTFS does not support fsync on directory handles).
// Atomicity on Windows relies on atomic file replacement where supported by the OS.
func syncDir(_ string) error {
	return nil
}
