//go:build !windows

package uci

import "os"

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
