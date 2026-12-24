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
	if os.Getenv("NP_PBR_SUBPROC_MODE") != "apply_and_fail" {
		return
	}
	storeDir := os.Getenv("NP_PBR_STORE_DIR")
	binDir := os.Getenv("NP_PBR_BIN_DIR")
	recPath := filepath.Join(storeDir, "pbr-recovery.json")
	pbr.SetRecoveryFilePath(recPath)
	t.Setenv("PATH", binDir)

	writeExec := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	// Stub sysctl/nft/ip (kernel behavior simulated via POSIX stubs; Go code & OS process boundary are real).
	writeExec("sysctl", `
if [ "$1" = "-n" ]; then
  echo "1"
  exit 0
fi
if [ "$1" = "-w" ] && [ "$2" = "net.ipv4.conf.lo.rp_filter=2" ]; then
  exit 0
fi
exit 1
`)
	writeExec("nft", `exit 0`)
	writeExec("ip", `
if [ "$1" = "route" ] && [ "$2" = "flush" ] && [ "$4" = "201" ]; then
  exit 1
fi
exit 0
`)

	// Use real production PBR path on `lo` (always UP in Linux containers) so ApplyClientRouteWithMAC
	// exercises ensurePBRChains -> slotForDevice -> persistDevTableMapping -> saveOriginalRPFilter ->
	// persistRPFilterOriginal -> persistRouteTableID -> syncDeviceRouting -> nft pbr_mark.
	if err := pbr.ApplyClientRouteWithMAC("198.18.20.10", "02:aa:bb:cc:dd:10", "lo", true, []string{"br-lan"}); err != nil {
		t.Fatalf("ApplyClientRouteWithMAC failed in child process 1: %v", err)
	}
	if err := pbr.CleanupAll(); err == nil {
		t.Fatal("expected first process cleanup to fail when sysctl restore & table 201 flush fail")
	}
}

func TestPBRRecoveryAcrossRealCLIProcessRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX sh stub commands required")
	}
	storeDir := t.TempDir()
	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "restore.log")

	// 1. Run child process 1 (separate OS process) invoking production PBR functions, then exiting with failed cleanup.
	sub := exec.Command(os.Args[0], "-test.run=TestPBRSubprocessRestartHelper")
	sub.Env = append(os.Environ(),
		"NP_PBR_SUBPROC_MODE=apply_and_fail",
		"NP_PBR_STORE_DIR="+storeDir,
		"NP_PBR_BIN_DIR="+binDir,
	)
	if out, err := sub.CombinedOutput(); err != nil {
		t.Fatalf("child process 1 failed unexpectedly: %v\n%s", err, string(out))
	}
	recPath := filepath.Join(storeDir, "pbr-recovery.json")
	rawRec, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatalf("expected pbr-recovery.json created by production ApplyClientRouteWithMAC: %v", err)
	}
	if !strings.Contains(string(rawRec), `"lo": 201`) || !strings.Contains(string(rawRec), `"lo": "1"`) {
		t.Fatalf("expected durable dev_tables and orig_rp_filter written by production code, got:\n%s", string(rawRec))
	}

	// 2. Build the real `netpilot` CLI binary into a temp dir.
	npBin := filepath.Join(t.TempDir(), "netpilot")
	build := exec.Command("go", "build", "-o", npBin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build netpilot failed: %v\n%s", err, string(out))
	}

	// 3. Configure succeeding POSIX stub utilities (kernel commands simulated) so real CLI `--cleanup` reconciles all state.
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
	if !strings.Contains(string(logged), "sysctl -w net.ipv4.conf.lo.rp_filter=1") {
		t.Fatalf("expected real CLI process to restore lo rp_filter=1, log=%q", string(logged))
	}
	if !strings.Contains(string(logged), "ip route flush table 201") {
		t.Fatalf("expected real CLI process to flush recorded table 201, log=%q", string(logged))
	}
	if _, statErr := os.Stat(recPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected pbr-recovery.json removed only after successful CLI cleanup, err=%v", statErr)
	}
}
