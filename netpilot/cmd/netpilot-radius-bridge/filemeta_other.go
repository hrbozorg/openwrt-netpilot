//go:build !linux && !windows

package main

func readFileXattrs(_ string) ([]xattrEntry, bool, error) {
	return nil, false, nil
}

func writeFileXattrs(_ string, _ []xattrEntry) error {
	return nil
}
