//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

func listxattrRaw(path string, buf []byte) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	var ptr uintptr
	if len(buf) > 0 {
		ptr = uintptr(unsafe.Pointer(&buf[0]))
	}
	n, _, errno := syscall.Syscall(syscall.SYS_LISTXATTR, uintptr(unsafe.Pointer(p)), ptr, uintptr(len(buf)))
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func getxattrRaw(path, attr string, buf []byte) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	a, err := syscall.BytePtrFromString(attr)
	if err != nil {
		return 0, err
	}
	var ptr uintptr
	if len(buf) > 0 {
		ptr = uintptr(unsafe.Pointer(&buf[0]))
	}
	n, _, errno := syscall.Syscall6(syscall.SYS_GETXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(a)), ptr, uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func setxattrRaw(path, attr string, val []byte) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	a, err := syscall.BytePtrFromString(attr)
	if err != nil {
		return err
	}
	var ptr uintptr
	if len(val) > 0 {
		ptr = uintptr(unsafe.Pointer(&val[0]))
	}
	_, _, errno := syscall.Syscall6(syscall.SYS_SETXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(a)), ptr, uintptr(len(val)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func isXattrUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS)
}

func readFileXattrs(path string) ([]xattrEntry, bool, error) {
	sz, err := listxattrRaw(path, nil)
	if err != nil {
		if isXattrUnsupported(err) || errors.Is(err, syscall.ENODATA) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if sz == 0 {
		return nil, true, nil
	}
	buf := make([]byte, sz)
	n, err := listxattrRaw(path, buf)
	if err != nil {
		if isXattrUnsupported(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	rawNames := bytes.Split(buf[:n], []byte{0})
	var out []xattrEntry
	for _, rn := range rawNames {
		if len(rn) == 0 {
			continue
		}
		name := string(rn)
		vsz, err := getxattrRaw(path, name, nil)
		if err != nil {
			if errors.Is(err, syscall.ENODATA) {
				continue
			}
			return nil, true, fmt.Errorf("getxattr %s: %w", name, err)
		}
		var val []byte
		if vsz > 0 {
			val = make([]byte, vsz)
			vn, err := getxattrRaw(path, name, val)
			if err != nil {
				return nil, true, fmt.Errorf("getxattr %s: %w", name, err)
			}
			val = val[:vn]
		}
		out = append(out, xattrEntry{Name: name, Value: val})
	}
	return out, true, nil
}

func writeFileXattrs(path string, xattrs []xattrEntry) error {
	for _, xa := range xattrs {
		if err := setxattrRaw(path, xa.Name, xa.Value); err != nil {
			return fmt.Errorf("setxattr %s: %w", xa.Name, err)
		}
	}
	return nil
}
