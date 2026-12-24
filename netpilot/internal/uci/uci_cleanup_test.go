package uci

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSyncDHCPCaptiveOption114MissingUCI(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	// Required cleanup MUST fail loudly when uci is unavailable.
	err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, true)
	if err == nil || !strings.Contains(err.Error(), "uci binary unavailable") {
		t.Fatalf("expected error when required uci binary unavailable, got %v", err)
	}

	// Optional sync remains a clean no-op on non-OpenWrt hosts.
	if err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, false); err != nil {
		t.Fatalf("expected nil when uci is optional and absent, got %v", err)
	}
}

func TestSyncDHCPCaptiveOption114RetriesFailedReload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	t.Run("commit_ok_reload_fails_then_clean_uci_retries_reload", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "dhcp-option114-pending.json")
		SetOption114StatePath(statePath)
		defer SetOption114StatePath("")

		binDir := t.TempDir()
		uciState := filepath.Join(t.TempDir(), "opt114.val")
		reloadLog := filepath.Join(t.TempDir(), "reload.log")
		allowReload := filepath.Join(t.TempDir(), "allow-reload")
		if err := os.WriteFile(uciState, []byte("114,http://198.18.0.1:8085/captive-api 6,198.18.0.1"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(`#!/bin/sh
if [ "$2" = "get" ]; then
  if [ -f "`+uciState+`" ]; then
    IFS= read -r line < "`+uciState+`"
    echo "$line"
    exit 0
  fi
  exit 1
fi
if [ "$2" = "delete" ]; then
  : > "`+uciState+`"
  exit 0
fi
if [ "$1" = "add_list" ]; then
  val="${2#dhcp.lan.dhcp_option=}"
  echo "$val" >> "`+uciState+`"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		fakeDnsmasq := filepath.Join(binDir, "dnsmasq-init")
		if err := os.WriteFile(fakeDnsmasq, []byte(`#!/bin/sh
echo "reload" >> "`+reloadLog+`"
if [ ! -f "`+allowReload+`" ]; then
  echo "dnsmasq reload failed" >&2
  exit 1
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		origInit := dnsmasqInitPath
		dnsmasqInitPath = fakeDnsmasq
		defer func() { dnsmasqInitPath = origInit }()
		t.Setenv("PATH", binDir)

		// First invocation: UCI commit succeeds (removes option 114, keeps option 6), dnsmasq reload fails.
		if err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, true); err == nil || !strings.Contains(err.Error(), "dnsmasq reload") {
			t.Fatalf("expected dnsmasq reload error on first call, got %v", err)
		}
		if pending, pErr := loadOption114Pending(statePath); pErr != nil || !pending {
			t.Fatalf("expected reload_pending=true after failed reload, got %v err=%v", pending, pErr)
		}

		// Second invocation: UCI is already clean (changed == false), dnsmasq reload now succeeds.
		if err := os.WriteFile(reloadLog, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(allowReload, []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, true); err != nil {
			t.Fatalf("expected second call to retry reload and succeed, got %v", err)
		}
		reloaded, _ := os.ReadFile(reloadLog)
		if !strings.Contains(string(reloaded), "reload") {
			t.Fatalf("expected dnsmasq reload to actually run on second call, log=%q", string(reloaded))
		}
		if _, statErr := os.Stat(statePath); !os.IsNotExist(statErr) {
			t.Fatalf("expected reload-pending marker removed after successful reload, err=%v", statErr)
		}
		// Unrelated DHCP option 6 must remain untouched.
		keptVal, _ := os.ReadFile(uciState)
		if !strings.Contains(string(keptVal), "6,198.18.0.1") {
			t.Fatalf("unrelated DHCP option 6 lost: %q", string(keptVal))
		}
	})

	t.Run("ctx_expires_after_commit_before_reload_then_next_call_reconciles", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "dhcp-option114-pending.json")
		SetOption114StatePath(statePath)
		defer SetOption114StatePath("")

		binDir := t.TempDir()
		reloadLog := filepath.Join(t.TempDir(), "reload2.log")
		sleepBin := "/bin/sleep"
		if _, err := os.Stat(sleepBin); err != nil {
			sleepBin = "sleep"
		}
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte(`#!/bin/sh
if [ "$2" = "get" ]; then
  echo "114,http://198.18.0.1:8085/captive-api"
  exit 0
fi
if [ "$1" = "commit" ]; then
  exec `+sleepBin+` 0.15
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		fakeDnsmasq := filepath.Join(binDir, "dnsmasq-init")
		if err := os.WriteFile(fakeDnsmasq, []byte(`#!/bin/sh
echo "reload" >> "`+reloadLog+`"
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		origInit := dnsmasqInitPath
		dnsmasqInitPath = fakeDnsmasq
		defer func() { dnsmasqInitPath = origInit }()
		t.Setenv("PATH", binDir)

		// First call times out during/right after commit before reload runs.
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		if err := SyncDHCPCaptiveOption114ContextRequired(ctx, "", false, true); err == nil {
			t.Fatal("expected deadline error after commit before reload")
		}
		if pending, pErr := loadOption114Pending(statePath); pErr != nil || !pending {
			t.Fatalf("expected reload_pending=true preserved, got %v err=%v", pending, pErr)
		}

		// Next invocation sees already-clean UCI and succeeds after executing reload.
		if err := os.WriteFile(filepath.Join(binDir, "uci"), []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := SyncDHCPCaptiveOption114ContextRequired(context.Background(), "", false, true); err != nil {
			t.Fatalf("expected reconciliation reload to succeed, got %v", err)
		}
		reloaded, _ := os.ReadFile(reloadLog)
		if !strings.Contains(string(reloaded), "reload") {
			t.Fatalf("expected dnsmasq reload executed during reconciliation, log=%q", string(reloaded))
		}
	})
}
