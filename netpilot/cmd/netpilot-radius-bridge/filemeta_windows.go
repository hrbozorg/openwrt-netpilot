//go:build windows

package main

import "os"

func captureFileMeta(_ string, fi os.FileInfo) (fileMeta, error) {
	return fileMeta{Mode: fullPermMode(fi.Mode())}, nil
}

func applyFileMeta(path string, meta fileMeta) error {
	return os.Chmod(path, fullPermMode(meta.Mode))
}
