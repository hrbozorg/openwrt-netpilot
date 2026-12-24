package tc

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCleanupAllReportsCommandErrorsAndBoundsTimeouts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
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
		if err := os.WriteFile(tcStub, []byte("#!/bin/sh\nsleep 15\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "tc class show") {
			t.Fatalf("expected bounded tc timeout error returned, got %v", err)
		}
	})
}
