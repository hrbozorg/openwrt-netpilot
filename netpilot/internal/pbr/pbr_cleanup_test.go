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

func TestApplyClientRouteAbortsOnRecoveryMarkerFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
	SetRecoveryFilePath(recPath)
	defer SetRecoveryFilePath("")

	// Seed corrupt recovery record AND pretend pbrChainsSig already matches cached signature.
	if err := os.WriteFile(recPath, []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	pbrChainsSig = "br-lan"
	appliedRoutes = map[string]appliedRoute{}
	origRPFilter = map[string]string{}
	devSlots = map[string]int{}
	nextSlot = 1
	mu.Unlock()
	defer func() {
		mu.Lock()
		pbrChainsSig = ""
		appliedRoutes = map[string]appliedRoute{}
		devSlots = map[string]int{}
		nextSlot = 1
		mu.Unlock()
	}()

	bin := t.TempDir()
	mutLog := filepath.Join(t.TempDir(), "mutations.log")
	writeStub(t, bin, "nft", `echo "nft $*" >> `+mutLog+`; exit 0`)
	writeStub(t, bin, "ip", `echo "ip $*" >> `+mutLog+`; exit 0`)
	writeStub(t, bin, "sysctl", `echo "sysctl $*" >> `+mutLog+`; exit 0`)
	t.Setenv("PATH", bin)

	// Down interface (nonexistent name, valid <=15 char Linux ifname) + killSwitch=true MUST abort before ANY mutation.
	err := ApplyClientRouteWithMAC("198.18.20.10", "02:aa:bb:cc:dd:10", "absent-vpn0", true, []string{"br-lan"})
	if err == nil {
		t.Fatal("expected ApplyClientRouteWithMAC to abort when recovery marker is corrupt")
	}
	if b, _ := os.ReadFile(mutLog); len(strings.TrimSpace(string(b))) != 0 {
		t.Fatalf("NO nft/ip/sysctl mutation may run after recovery marker failure, got:\n%s", string(b))
	}

	// Now remove corrupt record -> normal kill-switch setup persists recovery record + route table ID and succeeds.
	if err := os.Remove(recPath); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	pbrChainsSig = ""
	mu.Unlock()
	if err := ApplyClientRouteWithMAC("198.18.20.10", "02:aa:bb:cc:dd:10", "absent-vpn0", true, []string{"br-lan"}); err != nil {
		t.Fatalf("expected normal kill-switch setup to succeed with healthy recovery path, got %v", err)
	}
	rec, exists, rErr := loadRecoveryRecord(recPath)
	if rErr != nil || !exists || !rec.RulesActive || len(rec.RouteTables) != 1 {
		t.Fatalf("expected durable RulesActive=true and persisted route table, got exists=%v rec=%+v err=%v", exists, rec, rErr)
	}
}

func TestCleanupAllRetriesRecordedRouteTableAfterRuleDeleted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
	SetRecoveryFilePath(recPath)
	defer SetRecoveryFilePath("")

	if err := persistRouteTableID(201); err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "ip.log")
	allowFlush := filepath.Join(t.TempDir(), "allow-flush")
	rulePresent := filepath.Join(t.TempDir(), "rule-present")
	if err := os.WriteFile(rulePresent, []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	writeStub(t, bin, "nft", "exit 0")
	writeStub(t, bin, "ip", `
echo "$*" >> `+logFile+`
if [ "$1" = "rule" ] && [ "$2" = "show" ]; then
  if [ -f "`+rulePresent+`" ]; then
    echo "201:	from all fwmark 0x4e500001/0xffff00ff lookup 201"
  fi
  exit 0
fi
if [ "$1" = "rule" ] && [ "$2" = "del" ]; then
  rm -f "`+rulePresent+`"
  exit 0
fi
if [ "$1" = "route" ] && [ "$2" = "flush" ] && [ "$4" = "201" ]; then
  if [ ! -f "`+allowFlush+`" ]; then
    echo "flush temporarily failed" >&2
    exit 1
  fi
  exit 0
fi
exit 0
`)
	t.Setenv("PATH", bin)

	// First cleanup: rule del succeeds (rule disappears), route flush table 201 fails.
	if err := CleanupAll(); err == nil || !strings.Contains(err.Error(), "201") {
		t.Fatalf("expected table 201 flush failure on first cleanup, got %v", err)
	}
	// Clear all package-global state.
	mu.Lock()
	origRPFilter = map[string]string{}
	appliedRoutes = map[string]appliedRoute{}
	pbrChainsSig = ""
	devSlots = map[string]int{}
	nextSlot = 1
	mu.Unlock()

	rec, exists, rErr := loadRecoveryRecord(recPath)
	if rErr != nil || !exists || len(rec.RouteTables) != 1 || rec.RouteTables[0] != 201 {
		t.Fatalf("expected table 201 preserved in recovery record, got exists=%v rec=%+v err=%v", exists, rec, rErr)
	}

	// Second cleanup: ip rule show returns NO NetPilot rules, flush now succeeds.
	if err := os.WriteFile(logFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowFlush, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupAll(); err != nil {
		t.Fatalf("expected second cleanup to succeed, got %v", err)
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), "route flush table 201") {
		t.Fatalf("expected second cleanup to retry ip route flush table 201, log=%q", string(logged))
	}
	if _, statErr := os.Stat(recPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected recovery record removed only after flush succeeded, err=%v", statErr)
	}
}

func TestValidateRecoveryRecordRejectsArbitraryTableID(t *testing.T) {
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, RouteTables: []int{253}}); err == nil {
		t.Fatal("expected default table 253 rejected")
	}
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, RouteTables: []int{254}}); err == nil {
		t.Fatal("expected main table 254 rejected")
	}
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, RouteTables: []int{255}}); err == nil {
		t.Fatal("expected local table 255 rejected")
	}
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, RouteTables: []int{0}}); err == nil {
		t.Fatal("expected table 0 rejected")
	}
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, RouteTables: []int{999}}); err == nil {
		t.Fatal("expected table 999 rejected")
	}
	if err := validateRecoveryRecord(recoveryRecord{Version: 1, DevTables: map[string]int{"wg0": 201, "tun0": 201}}); err == nil {
		t.Fatal("expected duplicate dev_tables mapping rejected")
	}
	for _, ok := range []string{"br-lan", "eth0.2160", "wg0", "pppoe-wan"} {
		if !isValidLinuxIfaceName(ok) {
			t.Fatalf("expected valid Linux iface name accepted: %q", ok)
		}
	}
	for _, bad := range []string{"", "too-long-interface-name", "../wg0", "wg0/1", "wg\n0", "wg\x00", ".", ".."} {
		if err := validateRecoveryRecord(recoveryRecord{Version: 1, DevTables: map[string]int{bad: 201}}); err == nil {
			t.Fatalf("expected invalid iface name %q rejected in dev_tables", bad)
		}
		if err := validateRecoveryRecord(recoveryRecord{Version: 1, OrigRPFilter: map[string]string{bad: "1"}}); err == nil {
			t.Fatalf("expected invalid iface name %q rejected in orig_rp_filter", bad)
		}
	}
}

func TestSlotForDeviceStableAcrossRestartAndSkipsReservedTables(t *testing.T) {
	reset := func() {
		mu.Lock()
		devSlots = map[string]int{}
		appliedRoutes = map[string]appliedRoute{}
		origRPFilter = map[string]string{}
		pbrChainsSig = ""
		nextSlot = 1
		mu.Unlock()
	}

	t.Run("stable_mapping_with_reversed_order_after_restart", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		reset()

		// Process 1: allocate wg0 then tun0.
		sWG1, err := slotForDevice("wg0")
		if err != nil {
			t.Fatal(err)
		}
		sTUN1, err := slotForDevice("tun0")
		if err != nil {
			t.Fatal(err)
		}
		if sWG1 == sTUN1 {
			t.Fatalf("expected distinct slots, got %d and %d", sWG1, sTUN1)
		}

		// Process 2: wipe ALL package-global state, allocate in REVERSE order (tun0 then wg0).
		reset()
		sTUN2, err := slotForDevice("tun0")
		if err != nil {
			t.Fatal(err)
		}
		sWG2, err := slotForDevice("wg0")
		if err != nil {
			t.Fatal(err)
		}
		if sTUN2 != sTUN1 || sWG2 != sWG1 {
			t.Fatalf("mapping drifted across restart! got wg0=%d (want %d) tun0=%d (want %d)", sWG2, sWG1, sTUN2, sTUN1)
		}

		// Adding a third device must NOT reuse wg0 or tun0 slots.
		sOC, err := slotForDevice("oc0")
		if err != nil {
			t.Fatal(err)
		}
		if sOC == sWG1 || sOC == sTUN1 {
			t.Fatalf("new device reused existing slot %d", sOC)
		}
	})

	t.Run("skips_reserved_tables_253_254_255_and_reports_exhaustion", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "pbr-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		reset()
		defer reset()

		seen := map[int]bool{}
		const expectedValid = 87 // 90 (201..290) minus 3 reserved (253, 254, 255)
		for i := 0; i < expectedValid; i++ {
			dev := "vpn" + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))
			s, err := slotForDevice(dev)
			if err != nil {
				t.Fatalf("unexpected allocation error at %d: %v", i, err)
			}
			tid := baseTable + s
			if tid == 253 || tid == 254 || tid == 255 {
				t.Fatalf("allocated Linux reserved routing table %d!", tid)
			}
			if seen[tid] {
				t.Fatalf("duplicate routing table %d allocated!", tid)
			}
			seen[tid] = true
		}
		// 88th allocation MUST fail explicitly with exhaustion error and NOT cache an invalid slot.
		if s, err := slotForDevice("vpn-overflow"); err == nil {
			t.Fatalf("expected exhaustion error on 88th device, got slot %d", s)
		}
		mu.Lock()
		_, cached := devSlots["vpn-overflow"]
		mu.Unlock()
		if cached {
			t.Fatal("failed allocation must NOT cache an entry in devSlots")
		}
	})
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
