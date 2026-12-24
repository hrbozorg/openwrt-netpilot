package tc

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

func TestCleanupAllReportsCommandErrorsAndBoundsTimeouts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep binary not found")
	}
	t.Run("nft_error_is_returned", func(t *testing.T) {
		binDir := t.TempDir()
		nftStub := filepath.Join(binDir, "nft")
		if err := os.WriteFile(nftStub, []byte("#!/bin/sh\necho 'permission denied' >&2\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "nft delete table inet netpilot") {
			t.Fatalf("expected nft cleanup error returned, got %v", err)
		}
	})

	t.Run("hanging_tc_command_times_out_bounded", func(t *testing.T) {
		binDir := t.TempDir()
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte("#!/bin/sh\nexec "+sleepBin+" 15\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "tc class show") {
			t.Fatalf("expected bounded tc timeout error returned, got %v", err)
		}
	})

	t.Run("shared_deadline_stops_subsequent_commands", func(t *testing.T) {
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "calls.log")
		tcStub := filepath.Join(binDir, "tc")
		nftStub := filepath.Join(binDir, "nft")
		// tc runs before nft in CleanupAllContext; hang tc past the shared deadline so nft must be skipped.
		if err := os.WriteFile(tcStub, []byte("#!/bin/sh\necho tc >> "+logFile+"\nexec "+sleepBin+" 5\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nftStub, []byte("#!/bin/sh\necho nft >> "+logFile+"\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := CleanupAllContext(ctx, []string{"br-lan"})
		if err == nil {
			t.Fatal("expected deadline error from CleanupAllContext")
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("CleanupAllContext exceeded shared deadline: %s", time.Since(start))
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "nft") {
			t.Fatalf("expected subsequent nft commands skipped after shared deadline expired, log=%q", string(logged))
		}
	})

	t.Run("missing_tc_and_nft_report_incomplete_cleanup", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "tc binary unavailable") || !strings.Contains(err.Error(), "nft binary unavailable") {
			t.Fatalf("expected missing tc and nft errors, got %v", err)
		}
	})

	t.Run("all_utilities_present_and_clean_returns_nil", func(t *testing.T) {
		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, "tc"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\necho 'Error: No such file or directory' >&2\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := CleanupAll([]string{"br-lan"}); err != nil {
			t.Fatalf("expected clean no-op when utilities present and absent table, got %v", err)
		}
	})

	t.Run("no_active_state_optional_utilities_absent_is_clean", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if err := CleanupAllContextOpts(context.Background(), nil, CleanupOptions{RequireTC: false, RequireNFT: false}); err != nil {
			t.Fatalf("expected clean when no utilities required, got %v", err)
		}
	})
}
