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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("br-lan"); err != nil {
			t.Fatal(err)
		}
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("br-lan"); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "calls.log")
		tcStub := filepath.Join(binDir, "tc")
		nftStub := filepath.Join(binDir, "nft")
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
		t.Setenv("PATH", t.TempDir())
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "tc binary unavailable") || !strings.Contains(err.Error(), "nft binary unavailable") {
			t.Fatalf("expected missing tc and nft errors, got %v", err)
		}
	})

	t.Run("all_utilities_present_and_clean_returns_nil", func(t *testing.T) {
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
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
		SetRecoveryFilePath(filepath.Join(t.TempDir(), "tc-recovery.json"))
		defer SetRecoveryFilePath("")
		t.Setenv("PATH", t.TempDir())
		if err := CleanupAllContextOpts(context.Background(), nil, CleanupOptions{RequireTC: false, RequireNFT: false}); err != nil {
			t.Fatalf("expected clean when no utilities required, got %v", err)
		}
	})

	t.Run("legacy_iface_entry_treated_as_ambiguous_never_deleted", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := os.WriteFile(recPath, []byte(`{"version":1,"ifaces":["wlan9"],"updated_at":"2026-12-24T00:00:00Z"}`), 0600); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		if err := os.WriteFile(filepath.Join(binDir, "tc"), []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "class" ] && [ "$2" = "show" ] && [ "$4" = "wlan9" ]; then
  echo "class htb 1:999 root rate 1000Mbit ceil 1000Mbit"
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		err := CleanupAll([]string{"br-lan"})
		if err == nil || !strings.Contains(err.Error(), "ambiguous") {
			t.Fatalf("expected ambiguous ownership error preserving qdisc, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "qdisc del") {
			t.Fatalf("legacy ambiguous entry must NEVER delete qdisc, log=%q", string(logged))
		}
		if _, statErr := os.Stat(recPath); statErr != nil {
			t.Fatalf("expected tc-recovery.json retained on ambiguous ownership, err=%v", statErr)
		}
	})

	t.Run("missing_tc_with_durable_state_fails_even_with_empty_ifaces", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("wlan9"); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", t.TempDir())
		err := CleanupAllContextOpts(context.Background(), nil, CleanupOptions{RequireTC: false, RequireNFT: false})
		if err == nil || !strings.Contains(err.Error(), "tc binary unavailable") {
			t.Fatalf("expected missing tc error when durable tc state exists, got %v", err)
		}
		if _, statErr := os.Stat(recPath); statErr != nil {
			t.Fatalf("expected tc-recovery.json retained while tc unavailable, err=%v", statErr)
		}
	})

	t.Run("corrupt_tc_recovery_record_fails_closed", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := os.WriteFile(recPath, []byte("{bad-tc-rec"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", t.TempDir())
		err := CleanupAllContextOpts(context.Background(), nil, CleanupOptions{RequireTC: false, RequireNFT: false})
		if err == nil || !strings.Contains(err.Error(), "corrupt tc recovery record") {
			t.Fatalf("expected fail-closed error on corrupt tc recovery record, got %v", err)
		}
		if b, rErr := os.ReadFile(recPath); rErr != nil || string(b) != "{bad-tc-rec" {
			t.Fatalf("corrupt tc recovery record modified/deleted: err=%v data=%q", rErr, string(b))
		}
	})
}

func TestTCForeignQdiscPreservationAndPerDirectionOwnership(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}

	t.Run("foreign_root_htb_qdisc_refused_and_preserved", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc htb 1: root refcnt 2 r2q 10 default 0x10 direct_packets_stat 0"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCDownloadLimit(tcStub, "eth0", "198.18.1.10", 1024); err == nil || !strings.Contains(err.Error(), "foreign root qdisc") {
			t.Fatalf("expected foreign root qdisc refusal, got %v", err)
		}
		if err := CleanupAll([]string{"eth0"}); err != nil {
			t.Fatalf("expected cleanup to preserve foreign root qdisc without error, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "qdisc add") || strings.Contains(string(logged), "class replace") || strings.Contains(string(logged), "qdisc del") {
			t.Fatalf("foreign root HTB qdisc MUST NOT be modified or deleted, log=%q", string(logged))
		}
	})

	t.Run("foreign_ingress_qdisc_refused_and_preserved", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc ingress ffff: parent ffff:fff1 ----------------"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCUploadLimit(tcStub, "eth0", "198.18.1.10", 512); err == nil || !strings.Contains(err.Error(), "foreign ingress qdisc") {
			t.Fatalf("expected foreign ingress qdisc refusal, got %v", err)
		}
		if err := CleanupAll([]string{"eth0"}); err != nil {
			t.Fatalf("expected cleanup to preserve foreign ingress qdisc, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "qdisc add") || strings.Contains(string(logged), "filter replace") || strings.Contains(string(logged), "qdisc del") {
			t.Fatalf("foreign ingress qdisc MUST NOT be modified or deleted, log=%q", string(logged))
		}
	})

	t.Run("failed_qdisc_add_does_not_record_ownership_or_modify_iface", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "add" ]; then
  echo "RTNETLINK answers: File exists" >&2
  exit 2
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCDownloadLimit(tcStub, "eth0", "198.18.1.10", 1024); err == nil {
			t.Fatal("expected error when tc qdisc add fails")
		}
		if _, err := os.Stat(recPath); !os.IsNotExist(err) {
			t.Fatalf("must NOT record ownership when tc qdisc add failed, err=%v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "class replace") || strings.Contains(string(logged), "filter replace") {
			t.Fatalf("must NOT mutate classes/filters after tc qdisc add failed, log=%q", string(logged))
		}
	})

	t.Run("download_only_cleans_only_root_never_touches_ingress", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc noqueue 0: root refcnt 2"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCDownloadLimit(tcStub, "wlan9", "198.18.1.10", 1024); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logFile, nil, 0600); err != nil {
			t.Fatal(err)
		}
		InvalidateCache()
		if err := CleanupAll([]string{"br-lan"}); err != nil {
			t.Fatalf("expected clean download-only root cleanup, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if !strings.Contains(string(logged), "qdisc del dev wlan9 root") {
			t.Fatalf("expected NetPilot-owned wlan9 root qdisc deleted, log=%q", string(logged))
		}
		if strings.Contains(string(logged), "ingress") || strings.Contains(string(logged), "ffff:") {
			t.Fatalf("download-only cleanup must NEVER touch ingress, log=%q", string(logged))
		}
		if _, err := os.Stat(recPath); !os.IsNotExist(err) {
			t.Fatalf("expected tc-recovery.json removed after clean root removal, err=%v", err)
		}
	})

	t.Run("upload_only_cleans_only_ingress_never_touches_root", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc noqueue 0: root refcnt 2"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCUploadLimit(tcStub, "wlan9", "198.18.1.10", 512); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(logFile, nil, 0600); err != nil {
			t.Fatal(err)
		}
		InvalidateCache()
		if err := CleanupAll([]string{"br-lan"}); err != nil {
			t.Fatalf("expected clean upload-only ingress cleanup, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if !strings.Contains(string(logged), "qdisc del dev wlan9 ingress") {
			t.Fatalf("expected NetPilot-owned wlan9 ingress qdisc deleted, log=%q", string(logged))
		}
		if strings.Contains(string(logged), " root") || strings.Contains(string(logged), "parent 1:") {
			t.Fatalf("upload-only cleanup must NEVER touch root, log=%q", string(logged))
		}
	})

	t.Run("owned_qdisc_with_remaining_foreign_class_preserves_qdisc", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("wlan9"); err != nil {
			t.Fatal(err)
		}
		if err := recordRootArtifacts("wlan9", []string{"1:999"}, []int{10}); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "tc.log")
		if err := os.WriteFile(filepath.Join(binDir, "tc"), []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "class" ] && [ "$2" = "show" ] && [ "$4" = "wlan9" ]; then
  echo "class htb 1:50 root rate 10Mbit ceil 20Mbit"
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		err := CleanupAll([]string{"wlan9"})
		if err == nil || !strings.Contains(err.Error(), "preserving root qdisc") {
			t.Fatalf("expected root qdisc preserved error when foreign class remains, got %v", err)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "qdisc del dev wlan9 root") {
			t.Fatalf("must NOT delete root qdisc while foreign class 1:50 remains, log=%q", string(logged))
		}
		if _, statErr := os.Stat(recPath); statErr != nil {
			t.Fatalf("expected tc-recovery.json preserved after incomplete verification, err=%v", statErr)
		}
	})
}

func TestTCCollisionSafeAllocationAndIfaceValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}

	t.Run("foreign_filter_at_prio_20_survives_lan_bypass_sync", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("eth0"); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "lan.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte("#!/bin/sh\necho \"$*\" >> "+logFile+"\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
		portalSigMu.Lock()
		limitLANTraffic = false
		localSubnetsV4 = []string{"198.18.10.0/24"}
		portalSigMu.Unlock()
		defer func() {
			portalSigMu.Lock()
			localSubnetsV4 = nil
			portalSigMu.Unlock()
		}()

		existing := "filter parent 1: protocol ip pref 20 u32 fh 801::800\n"
		prios, err := syncTCLANSubnetBypassOnIface(tcStub, "eth0", "1:", true, existing)
		if err != nil {
			t.Fatalf("syncTCLANSubnetBypassOnIface failed: %v", err)
		}
		if len(prios) != 1 || prios[0] == 20 {
			t.Fatalf("expected LAN bypass allocated away from foreign prio 20, got %v", prios)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "filter del") || strings.Contains(string(logged), "prio 20 ") {
			t.Fatalf("foreign filter at prio 20 MUST NOT be deleted or replaced, log=%q", string(logged))
		}
	})

	t.Run("foreign_root_filter_and_class_collision_avoided_during_download_limit", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("eth0"); err != nil {
			t.Fatal(err)
		}
		if err := updateOwnedEntry("eth0", func(e *ifaceOwnership) {
			e.DefaultRootClass = "1:999"
			e.RootClasses = []string{"1:999"}
		}); err != nil {
			t.Fatal(err)
		}

		ip := "198.18.1.10"
		collidingID := ipToClassID(ip)
		collidingClass := strings.ToLower("1:" + strconvHex(collidingID))
		collidingPrio := tcIPFilterMinPrio + collidingID

		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "dl.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc htb 1: root refcnt 2 r2q 10 default 999"
  exit 0
fi
if [ "$1" = "class" ] && [ "$2" = "show" ]; then
  echo "class htb 1:999 root rate 1000Mbit ceil 1000Mbit"
  echo "class htb `+collidingClass+` root rate 50Mbit ceil 50Mbit"
  exit 0
fi
if [ "$1" = "filter" ] && [ "$2" = "show" ]; then
  echo "filter parent 1: protocol ip pref `+strconvDec(collidingPrio)+` u32 fh 800::800"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCDownloadLimit(tcStub, "eth0", ip, 2048); err != nil {
			t.Fatalf("applyTCDownloadLimit failed: %v", err)
		}
		ent, err := loadOwnedEntry("eth0")
		if err != nil {
			t.Fatal(err)
		}
		if ent.IPRootClass[ip] == collidingClass {
			t.Fatalf("foreign class %s was overwritten!", collidingClass)
		}
		if ent.IPRootFilter[ip] == collidingPrio {
			t.Fatalf("foreign root filter prio %d was overwritten!", collidingPrio)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "filter del") {
			t.Fatalf("must NOT run preemptive filter del on download limit, log=%q", string(logged))
		}
		if strings.Contains(string(logged), "classid "+collidingClass+" ") {
			t.Fatalf("must NOT call class replace on foreign class %s, log=%q", collidingClass, string(logged))
		}

		// Updating the SAME owned IP MUST reuse the exact same persisted class ID & prio after cache clear (restart).
		savedCls, savedPrio := ent.IPRootClass[ip], ent.IPRootFilter[ip]
		InvalidateCache()
		if err := applyTCDownloadLimit(tcStub, "eth0", ip, 4096); err != nil {
			t.Fatalf("update of owned IP failed: %v", err)
		}
		ent2, err := loadOwnedEntry("eth0")
		if err != nil {
			t.Fatal(err)
		}
		if ent2.IPRootClass[ip] != savedCls || ent2.IPRootFilter[ip] != savedPrio {
			t.Fatalf("owned class/prio drifted across restart: got (%s,%d) want (%s,%d)", ent2.IPRootClass[ip], ent2.IPRootFilter[ip], savedCls, savedPrio)
		}
	})

	t.Run("foreign_ingress_filter_collision_avoided_during_upload_limit", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedIngress("eth0"); err != nil {
			t.Fatal(err)
		}
		ip := "198.18.1.20"
		collidingPrio := tcIPFilterMinPrio + ipToClassID(ip)

		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "ul.log")
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
echo "$*" >> `+logFile+`
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc ingress ffff: parent ffff:fff1 ----------------"
  exit 0
fi
if [ "$1" = "filter" ] && [ "$2" = "show" ]; then
  echo "filter parent ffff: protocol ip pref `+strconvDec(collidingPrio)+` u32 fh 800::800"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCUploadLimit(tcStub, "eth0", ip, 1024); err != nil {
			t.Fatalf("applyTCUploadLimit failed: %v", err)
		}
		ent, err := loadOwnedEntry("eth0")
		if err != nil {
			t.Fatal(err)
		}
		if ent.IPIngressFilter[ip] == collidingPrio {
			t.Fatalf("foreign ingress filter prio %d was overwritten!", collidingPrio)
		}
		logged, _ := os.ReadFile(logFile)
		if strings.Contains(string(logged), "filter del") {
			t.Fatalf("must NOT run preemptive filter del on upload limit, log=%q", string(logged))
		}
	})

	t.Run("foreign_default_class_1_999_refused", func(t *testing.T) {
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		if err := recordOwnedRoot("eth0"); err != nil {
			t.Fatal(err)
		}
		binDir := t.TempDir()
		tcStub := filepath.Join(binDir, "tc")
		if err := os.WriteFile(tcStub, []byte(`#!/bin/sh
if [ "$1" = "qdisc" ] && [ "$2" = "show" ]; then
  echo "qdisc htb 1: root refcnt 2 default 999"
  exit 0
fi
if [ "$1" = "class" ] && [ "$2" = "show" ]; then
  echo "class htb 1:999 root rate 100Mbit ceil 100Mbit"
  exit 0
fi
exit 0
`), 0755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", binDir)
		if err := applyTCDownloadLimit(tcStub, "eth0", "198.18.1.30", 512); err == nil || !strings.Contains(err.Error(), "foreign HTB class 1:999") {
			t.Fatalf("expected refusal on foreign 1:999 class, got %v", err)
		}
	})

	t.Run("priority_exhaustion_fails_without_modifying_filters", func(t *testing.T) {
		occupied := map[int]bool{100: true, 101: true}
		if p, err := allocateSafePrio(occupied, nil, 100, 100, 101, 0, -1); err == nil {
			t.Fatalf("expected exhaustion error, got prio %d", p)
		}
	})

	t.Run("linux_iface_name_validation_accepts_valid_and_rejects_invalid", func(t *testing.T) {
		for _, ok := range []string{"br-lan", "eth0.2160", "wg0", "pppoe-wan", "veth0@if12", "wlan0_ap"} {
			if !isValidLinuxIfaceName(ok) {
				t.Fatalf("expected valid Linux iface name accepted: %q", ok)
			}
		}
		for _, bad := range []string{"", " ", "br-lan ", "very-long-interface-name", "../eth0", "eth0/1", "eth\x00", "eth\n0", ".", ".."} {
			if isValidLinuxIfaceName(bad) {
				t.Fatalf("expected invalid Linux iface name rejected: %q", bad)
			}
		}
		// Corrupt record containing invalid interface name must fail closed without rewriting.
		recPath := filepath.Join(t.TempDir(), "tc-recovery.json")
		SetRecoveryFilePath(recPath)
		defer SetRecoveryFilePath("")
		raw := `{"version":1,"entries":{"../bad":{"root_owned":true}},"updated_at":"2026-12-24T00:00:00Z"}`
		if err := os.WriteFile(recPath, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadRecoveryRecord(recPath); err == nil {
			t.Fatal("expected invalid persisted iface name rejected")
		}
		if after, _ := os.ReadFile(recPath); string(after) != raw {
			t.Fatalf("invalid recovery file must NOT be silently rewritten, got %q", string(after))
		}
	})
}

func strconvHex(v int) string {
	const digits = "0123456789abcdef"
	if v == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v&0xf]
		v >>= 4
	}
	return string(buf[i:])
}

func strconvDec(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
