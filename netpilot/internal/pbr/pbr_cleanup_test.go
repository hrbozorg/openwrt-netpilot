package pbr

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeStub(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupAllOptionalTablesAndMissingBinaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}

	t.Run("absent_optional_passwall_tables_are_clean", func(t *testing.T) {
		bin := t.TempDir()
		writeStub(t, bin, "nft", `
if [ "$1" = "list" ] && [ "$2" = "table" ]; then
  echo "Error: No such file or directory" >&2
  exit 1
fi
exit 0
`)
		t.Setenv("PATH", bin)
		mu.Lock()
		origRPFilter = map[string]string{}
		appliedRoutes = map[string]appliedRoute{}
		pbrChainsSig = ""
		mu.Unlock()
		if err := CleanupAll(); err != nil {
			t.Fatalf("expected absent optional passwall tables to succeed, got %v", err)
		}
	})

	t.Run("passwall_permission_error_is_returned", func(t *testing.T) {
		bin := t.TempDir()
		writeStub(t, bin, "nft", `
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$4" = "passwall" ]; then
  echo "Operation not permitted" >&2
  exit 1
fi
exit 0
`)
		t.Setenv("PATH", bin)
		err := CleanupAll()
		if err == nil || !strings.Contains(err.Error(), "passwall") {
			t.Fatalf("expected passwall permission error returned, got %v", err)
		}
	})

	t.Run("passwall_timeout_is_returned", func(t *testing.T) {
		sleepBin, err := exec.LookPath("sleep")
		if err != nil {
			t.Skip("sleep binary not found")
		}
		bin := t.TempDir()
		writeStub(t, bin, "nft", `
if [ "$1" = "list" ] && [ "$2" = "table" ] && [ "$4" = "passwall" ]; then
  exec `+sleepBin+` 5
fi
exit 0
`)
		t.Setenv("PATH", bin)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		err = CleanupAllContext(ctx)
		if err == nil || !strings.Contains(err.Error(), "passwall") {
			t.Fatalf("expected passwall timeout error returned, got %v", err)
		}
	})

	t.Run("missing_nft_with_active_routes_returns_error", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		mu.Lock()
		appliedRoutes = map[string]appliedRoute{"198.18.1.1": {OutIface: "wg0", Dev: "wg0", Up: true}}
		mu.Unlock()
		defer func() {
			mu.Lock()
			appliedRoutes = map[string]appliedRoute{}
			mu.Unlock()
		}()
		err := CleanupAll()
		if err == nil || !strings.Contains(err.Error(), "nft binary unavailable") {
			t.Fatalf("expected missing nft error when routes active, got %v", err)
		}
	})
}

func TestCleanupAllPreservesFailedRPFilterForRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	bin := t.TempDir()
	flagFile := filepath.Join(t.TempDir(), "allow-eth0")
	writeStub(t, bin, "sysctl", `
case "$2" in
  *eth0*)
    if [ ! -f "`+flagFile+`" ]; then
      echo "sysctl: permission denied on eth0" >&2
      exit 1
    fi
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
`)
	t.Setenv("PATH", bin)
	mu.Lock()
	origRPFilter = map[string]string{"eth0": "1", "wlan0": "2"}
	appliedRoutes = map[string]appliedRoute{}
	pbrChainsSig = ""
	mu.Unlock()

	err1 := CleanupAll()
	if err1 == nil || !strings.Contains(err1.Error(), "eth0") {
		t.Fatalf("expected eth0 restore failure on first attempt, got %v", err1)
	}
	mu.Lock()
	_, ethStillSaved := origRPFilter["eth0"]
	_, wlanStillSaved := origRPFilter["wlan0"]
	mu.Unlock()
	if !ethStillSaved || wlanStillSaved {
		t.Fatalf("expected eth0 preserved for retry and wlan0 removed (eth=%v wlan=%v)", ethStillSaved, wlanStillSaved)
	}

	// Retry once eth0 restoration succeeds -> origRPFilter must become empty.
	if err := os.WriteFile(flagFile, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err2 := CleanupAll(); err2 != nil {
		t.Fatalf("expected retry cleanup success, got %v", err2)
	}
	mu.Lock()
	rem := len(origRPFilter)
	mu.Unlock()
	if rem != 0 {
		t.Fatalf("expected origRPFilter empty after successful retry, got %d", rem)
	}
}
