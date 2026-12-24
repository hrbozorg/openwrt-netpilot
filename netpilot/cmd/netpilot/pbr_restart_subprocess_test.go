package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"netpilot/internal/pbr"
)

func TestPBRSubprocessRestartHelper(t *testing.T) {
	if os.Getenv("NP_PBR_SUBPROC_MODE") != "save_and_fail" {
		return
	}
	storeDir := os.Getenv("NP_PBR_STORE_DIR")
	binDir := os.Getenv("NP_PBR_BIN_DIR")
	recPath := filepath.Join(storeDir, "pbr-recovery.json")
	pbr.SetRecoveryFilePath(recPath)
	t.Setenv("PATH", binDir)

	if err := os.WriteFile(filepath.Join(binDir, "sysctl"), []byte("#!/bin/sh\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "nft"), []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ip"), []byte(`#!/bin/sh
if [ "$1" = "route" ] && [ "$2" = "flush" ] && [ "$4" = "201" ]; then
  exit 1
fi
exit 0
`), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, []byte(`{"version":1,"rules_active":true,"route_tables":[201],"orig_rp_filter":{"eth0":"1"},"updated_at":"2026-12-24T00:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := pbr.CleanupAll(); err == nil {
		t.Fatal("expected first process cleanup to fail when sysctl fails")
	}
}

func TestPBRRecoveryAcrossRealCLIProcessRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	storeDir := t.TempDir()
	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "restore.log")

	// 1. Run child process 1 (separate OS process) that persists state and exits after failed restore.
	sub := exec.Command(os.Args[0], "-test.run=TestPBRSubprocessRestartHelper")
	sub.Env = append(os.Environ(),
		"NP_PBR_SUBPROC_MODE=save_and_fail",
		"NP_PBR_STORE_DIR="+storeDir,
		"NP_PBR_BIN_DIR="+binDir,
	)
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("child process 1 failed unexpectedly: %v\n%s", err, string(out))
	}
	recPath := filepath.Join(storeDir, "pbr-recovery.json")
	if _, err := os.Stat(recPath); err != nil {
		t.Fatalf("expected pbr-recovery.json left on disk by child process 1: %v", err)
	}

	// 2. Build the real `netpilot` CLI binary into a temp dir.
	npBin := filepath.Join(t.TempDir(), "netpilot")
	build := exec.Command("go", "build", "-o", npBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build netpilot failed: %v\n%s", err, string(out))
	}

	// 3. Configure succeeding stub utilities (incl. uci & tc) so the real CLI `--cleanup` succeeds completely.
	writeExec := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeExec("sysctl", `echo "sysctl $*" >> `+logFile+`; exit 0`)
	writeExec("ip", `echo "ip $*" >> `+logFile+`; exit 0`)
	writeExec("nft", `echo "nft $*" >> `+logFile+`; exit 0`)
	writeExec("tc", `echo "tc $*" >> `+logFile+`; exit 0`)
	writeExec("uci", `exit 1`) // clean empty dhcp.lan.dhcp_option

	// 4. Execute the real `netpilot --db <storeDir> --cleanup --iface br-lan` in a brand-new OS process.
	cli := exec.Command(npBin, "--db", storeDir, "--cleanup", "--iface", "br-lan")
	cli.Env = append(os.Environ(), "PATH="+binDir)
	out, err := cli.CombinedOutput()
	if err != nil {
		t.Fatalf("real netpilot --cleanup failed: %v\n%s", err, string(out))
	}
	logged, _ := os.ReadFile(logFile)
	if !strings.Contains(string(logged), "sysctl -w net.ipv4.conf.eth0.rp_filter=1") {
		t.Fatalf("expected real CLI process to restore eth0 rp_filter=1, log=%q", string(logged))
	}
	if !strings.Contains(string(logged), "ip route flush table 201") {
		t.Fatalf("expected real CLI process to flush recorded table 201, log=%q", string(logged))
	}
	if _, statErr := os.Stat(recPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected pbr-recovery.json removed only after successful CLI cleanup, err=%v", statErr)
	}
}
