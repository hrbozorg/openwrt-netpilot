//go:build windows

package pbr

// syncDir is a no-op on Windows (NTFS does not support fsync on directory handles).
func syncDir(_ string) error {
	return nil
}
