//go:build linux

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLinuxFileOwnershipSpecialBitsAndXattrsPreserved(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on Linux to test chown and special permission bits")
	}
	radDir := t.TempDir()
	clientsPath := filepath.Join(radDir, "clients.conf")
	orig := "client custom_nas {\n\tipaddr = 198.18.10.42\n\tsecret = nas-placeholder\n}\n"
	if err := os.WriteFile(clientsPath, []byte(orig), 0640); err != nil {
		t.Fatal(err)
	}
	// Assign non-root owner/group (e.g., 65534:65534 or 1000:1001) and setgid bit (02640).
	const testUID = 1000
	const testGID = 1001
	if err := os.Chown(clientsPath, testUID, testGID); err != nil {
		t.Fatal(err)
	}
	wantMode := os.FileMode(0640) | os.ModeSetgid
	if err := os.Chmod(clientsPath, wantMode); err != nil {
		t.Fatal(err)
	}
	// Attempt to set a user xattr (filesystem may or may not support xattrs in tmpfs/overlay).
	wantXattr := false
	if err := setxattrRaw(clientsPath, "user.netpilot_test", []byte("meta-v1")); err == nil {
		wantXattr = true
	}

	// Run Wizard with forced validation failure -> rollback must restore exact content, UID, GID, mode (incl. setgid), and xattr.
	rep := RunWizard(WizardOptions{
		RadDir:  radDir,
		Backend: "files",
		Apply:   true,
		Secret:  "strong-linux-meta-secret-01",
		LookPathFn: func(file string) (string, error) {
			if file == "radiusd" {
				return "/usr/sbin/radiusd", nil
			}
			return "", errors.New("not found")
		},
		ExecFn: func(name string, args ...string) ([]byte, error) {
			return []byte("simulated radiusd failure"), errors.New("exit 1")
		},
	})
	if rep.Success || !rep.FilesRolledBack || !rep.FullRollback {
		t.Fatalf("expected full rollback, got %+v", rep)
	}

	gotBytes, err := os.ReadFile(clientsPath)
	if err != nil || !bytes.Equal(gotBytes, []byte(orig)) {
		t.Fatalf("content mismatch after rollback: err=%v got=%q", err, string(gotBytes))
	}
	fi, err := os.Stat(clientsPath)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != testUID || int(st.Gid) != testGID {
		t.Fatalf("ownership lost after rollback: got uid=%d gid=%d want %d:%d", st.Uid, st.Gid, testUID, testGID)
	}
	if fullPermMode(fi.Mode()) != wantMode {
		t.Fatalf("permission/special bits lost after rollback: got %#o want %#o", fullPermMode(fi.Mode()), wantMode)
	}
	if wantXattr {
		xas, supported, err := readFileXattrs(clientsPath)
		if err != nil || !supported {
			t.Fatalf("readFileXattrs after rollback failed: supported=%v err=%v", supported, err)
		}
		found := false
		for _, xa := range xas {
			if xa.Name == "user.netpilot_test" && string(xa.Value) == "meta-v1" {
				found = true
			}
		}
		if !found {
			t.Fatalf("xattr user.netpilot_test lost after rollback: %+v", xas)
		}
	}

	// Inspect the persistent backup manifest on disk (not just in-memory rollback).
	manifestPath := filepath.Join(rep.BackupDir, "pre-install", "metadata.json")
	mInfo, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("missing backup metadata manifest: %v", err)
	}
	if mInfo.Mode().Perm() != 0600 {
		t.Fatalf("metadata.json perm = %#o, want 0600", mInfo.Mode().Perm())
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var entries []struct {
		OrigPath  string      `json:"orig_path"`
		Mode      os.FileMode `json:"mode"`
		HasOwner  bool        `json:"has_owner"`
		UID       int         `json:"uid"`
		GID       int         `json:"gid"`
		HasXattrs bool        `json:"has_xattrs"`
		Xattrs    []struct {
			Name        string `json:"name"`
			ValueBase64 string `json:"value_base64"`
		} `json:"xattrs"`
	}
	if err := json.Unmarshal(rawManifest, &entries); err != nil {
		t.Fatalf("invalid metadata.json: %v", err)
	}
	var matched bool
	for _, e := range entries {
		if e.OrigPath != clientsPath {
			continue
		}
		matched = true
		if !e.HasOwner || e.UID != testUID || e.GID != testGID {
			t.Fatalf("manifest owner mismatch: %+v", e)
		}
		if fullPermMode(e.Mode) != wantMode {
			t.Fatalf("manifest mode mismatch: got %#o want %#o", fullPermMode(e.Mode), wantMode)
		}
		if wantXattr {
			if !e.HasXattrs || len(e.Xattrs) == 0 {
				t.Fatalf("manifest missing persisted xattrs: %+v", e)
			}
			foundXA := false
			for _, xa := range e.Xattrs {
				if xa.Name == "user.netpilot_test" {
					dec, dErr := base64.StdEncoding.DecodeString(xa.ValueBase64)
					if dErr != nil || string(dec) != "meta-v1" {
						t.Fatalf("manifest xattr decode mismatch: err=%v got=%q", dErr, string(dec))
					}
					foundXA = true
				}
			}
			if !foundXA {
				t.Fatalf("manifest missing user.netpilot_test: %+v", e.Xattrs)
			}
		}
	}
	if !matched {
		t.Fatalf("clients.conf entry not found in metadata.json")
	}

	// Also verify metadata preserved on SUCCESSFUL Wizard apply (not just rollback).
	repOK := RunWizard(WizardOptions{
		RadDir:     radDir,
		Backend:    "files",
		Apply:      true,
		Secret:     "strong-linux-meta-secret-02",
		LookPathFn: func(string) (string, error) { return "", errors.New("not found") },
	})
	if !repOK.Success {
		t.Fatalf("expected wizard apply success: %+v", repOK.Messages)
	}
	fi2, err := os.Stat(clientsPath)
	if err != nil {
		t.Fatal(err)
	}
	st2 := fi2.Sys().(*syscall.Stat_t)
	if int(st2.Uid) != testUID || int(st2.Gid) != testGID || fullPermMode(fi2.Mode()) != wantMode {
		t.Fatalf("metadata lost after successful apply: uid=%d gid=%d mode=%#o (want %d:%d %#o)",
			st2.Uid, st2.Gid, fullPermMode(fi2.Mode()), testUID, testGID, wantMode)
	}
}
