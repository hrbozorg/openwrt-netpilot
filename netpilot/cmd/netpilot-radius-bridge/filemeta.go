package main

import "os"

type xattrEntry struct {
	Name  string
	Value []byte
}

type fileMeta struct {
	Mode      os.FileMode
	HasOwner  bool
	UID       int
	GID       int
	HasXattrs bool
	Xattrs    []xattrEntry
}

const fullPermMask = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

func fullPermMode(m os.FileMode) os.FileMode {
	return m & fullPermMask
}
