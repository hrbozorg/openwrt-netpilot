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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "pbr-recovery.json"))
		defer SetRecoveryFilePath("")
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "pbr-recovery.json"))
		defer SetRecoveryFilePath("")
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "pbr-recovery.json"))
		defer SetRecoveryFilePath("")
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
		recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := markRulesActive(); err != nil {
			t.Fatal(err)
		}
		// Simulate fresh process: package-global maps empty; only durable record exists on disk.
		mu.Lock()
		appliedRoutes = map[string]appliedRoute{}
		pbrChainsSig = ""
		origRPFilter = map[string]string{}
		mu.Unlock()
		t.Setenv("PATH", t.TempDir())
		err := CleanupAll()
		if err == nil || !strings.Contains(err.Error(), "nft binary unavailable") || !strings.Contains(err.Error(), "ip binary unavailable") {
			t.Fatalf("expected missing nft and ip errors from durable state in fresh process, got %v", err)
		}
	})

	t.Run("missing_sysctl_with_durable_rp_filter_returns_error", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := persistRPFilterOriginal("eth0", "1"); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		origRPFilter = map[string]string{}
		appliedRoutes = map[string]appliedRoute{}
		pbrChainsSig = ""
		mu.Unlock()
		bin := t.TempDir()
		writeStub(t, bin, "nft", "exit 0")
		writeStub(t, bin, "ip", "exit 0")
		t.Setenv("PATH", bin)
		err := CleanupAll()
		if err == nil || !strings.Contains(err.Error(), "sysctl binary unavailable") {
			t.Fatalf("expected missing sysctl error from durable rp_filter record, got %v", err)
		}
	})

	t.Run("no_active_state_and_no_utilities_is_clean", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		mu.Lock()
		origRPFilter = map[string]string{}
		appliedRoutes = map[string]appliedRoute{}
		pbrChainsSig = ""
		mu.Unlock()
		t.Setenv("PATH", t.TempDir())
		if err := CleanupAll(); err != nil {
			t.Fatalf("expected clean no-op when no active PBR state exists, got %v", err)
		}
	})
}

func TestCleanupAllPersistsRPFilterAcrossProcessRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
	SetRecoveryFilePath(recPath)
	defer SetRecoveryFilePath("")

	// 1. Save original rp_filter durably, and verify it is NOT overwritten by a subsequent modified value.
	if err := persistRPFilterOriginal("eth0", "1"); err != nil {
		t.Fatal(err)
	}
	if err := persistRPFilterOriginal("eth0", "2"); err != nil {
		t.Fatal(err)
	}
	if err := markRulesActive(); err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "sysctl.log")
	writeStub(t, bin, "nft", "exit 0")
	writeStub(t, bin, "ip", "exit 0")
	// Fail sysctl restore on first process attempt.
	writeStub(t, bin, "sysctl", `echo "$*" >> `+logFile+`; echo "permission denied" >&2; exit 1`)
	t.Setenv("PATH", bin)

	if err := CleanupAll(); err == nil {
		t.Fatal("expected cleanup error when sysctl restore fails")
	}

	// 2. Simulate actual process exit: discard ALL package-global maps!
	mu.Lock()
	origRPFilter = map[string]string{}
	appliedRoutes = map[string]appliedRoute{}
	pbrChainsSig = ""
	devSlots = map[string]int{}
	nextSlot = 1
	mu.Unlock()

	// Recovery record MUST still exist on disk with original value "1".
	rec, exists, err := loadRecoveryRecord(recPath)
	if err != nil || !exists || rec.OrigRPFilter["eth0"] != "1" || !rec.RulesActive {
		t.Fatalf("expected durable recovery record preserved with eth0=1, got exists=%v rec=%+v err=%v", exists, rec, err)
	}

	// 3. Second fresh process: sysctl now succeeds -> restores exact original value "1" and removes record.
	writeStub(t, bin, "sysctl", `echo "$*" >> `+logFile+`; exit 0`)
	if err := CleanupAll(); err != nil {
		t.Fatalf("expected second-process cleanup to succeed, got %v", err)
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), "net.ipv4.conf.eth0.rp_filter=1") {
		t.Fatalf("expected exact original rp_filter=1 restored, log=%q", string(logged))
	}
	if _, statErr := os.Stat(recPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected recovery record removed only after clean restoration, err=%v", statErr)
	}
}

func TestCleanupAllFailsClosedOnCorruptRecoveryRecord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
	SetRecoveryFilePath(recPath)
	defer SetRecoveryFilePath("")
	if err := os.WriteFile(recPath, []byte("{corrupt-recovery"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	writeStub(t, bin, "nft", "exit 0")
	writeStub(t, bin, "ip", "exit 0")
	t.Setenv("PATH", bin)

	if err := CleanupAll(); err == nil || !strings.Contains(err.Error(), "corrupt pbr recovery record") {
		t.Fatalf("expected fail-closed error on corrupt recovery record, got %v", err)
	}
	// Corrupt record must remain preserved, never silently overwritten or deleted.
	if b, err := os.ReadFile(recPath); err != nil || string(b) != "{corrupt-recovery" {
		t.Fatalf("corrupt recovery record was modified/deleted: err=%v data=%q", err, string(b))
	}
}

func TestCleanupAllPreservesFailedRPFilterForRetry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	SetRecoveryFilePath(filepath.Join(t.TempDir(), "pbr-recovery.json"))
	defer SetRecoveryFilePath("")
	bin := t.TempDir()
	flagFile := filepath.Join(t.TempDir(), "allow-eth0")
	writeStub(t, bin, "nft", "exit 0")
	writeStub(t, bin, "ip", "exit 0")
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
