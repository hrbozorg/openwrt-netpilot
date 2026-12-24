//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

func captureFileMeta(path string, fi os.FileInfo) (fileMeta, error) {
	meta := fileMeta{
		Mode: fullPermMode(fi.Mode()),
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st != nil {
		meta.HasOwner = true
		meta.UID = int(st.Uid)
		meta.GID = int(st.Gid)
	}
	xattrs, supported, err := readFileXattrs(path)
	if err != nil {
		return meta, fmt.Errorf("read extended attributes on %s: %w", path, err)
	}
	if supported && len(xattrs) > 0 {
		meta.HasXattrs = true
		meta.Xattrs = xattrs
	}
	return meta, nil
}

// applyFileMeta restores ownership, full permission bits (including setuid/setgid/sticky),
// and extended attributes/ACLs in a safe order: Chown FIRST (since chown clears setuid/setgid
// on Linux), then Chmod, then xattrs/ACLs.
func applyFileMeta(path string, meta fileMeta) error {
	if meta.HasOwner {
		if meta.UID != os.Geteuid() || meta.GID != os.Getegid() {
			if err := os.Chown(path, meta.UID, meta.GID); err != nil {
				return fmt.Errorf("preserve ownership (%d:%d) on %s: %w", meta.UID, meta.GID, path, err)
			}
		}
	}
	if err := os.Chmod(path, fullPermMode(meta.Mode)); err != nil {
		return fmt.Errorf("preserve mode (%#o) on %s: %w", fullPermMode(meta.Mode), path, err)
	}
	if meta.HasXattrs && len(meta.Xattrs) > 0 {
		if err := writeFileXattrs(path, meta.Xattrs); err != nil {
			return fmt.Errorf("restore extended attributes/ACLs on %s: %w", path, err)
		}
	}
	return nil
}
