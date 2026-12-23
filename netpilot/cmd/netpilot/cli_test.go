package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

func testCLIEnv(t *testing.T) (cliEnv, string) {
	t.Helper()
	dir := t.TempDir()
	radDir := filepath.Join(dir, "freeradius3")
	if err := os.MkdirAll(filepath.Join(radDir, "mods-enabled"), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(radDir, "mods-enabled", "files"), []byte(""), 0644)
	_ = os.WriteFile(filepath.Join(radDir, "mods-enabled", "pap"), []byte(""), 0644)
	return cliEnv{
		radiusDir:   radDir,
		skipNet:     true,
		skipService: true,
	}, filepath.Join(dir, "test.db")
}

func TestDispatchCLIHelpAndVersion(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		var out, errBuf bytes.Buffer
		handled, code, _ := dispatchCLI(args, strings.NewReader(""), &out, &errBuf)
		if !handled || code != 0 {
			t.Fatalf("%v: handled=%v code=%d", args, handled, code)
		}
		for _, want := range []string{"status", "secret", "user", "session", "voucher", "radius", "cleanup", "run"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("%v: usage missing %q:\n%s", args, want, out.String())
			}
		}
	}

	for _, sub := range []string{"user", "session", "voucher", "radius"} {
		var out, errBuf bytes.Buffer
		handled, code, _ := dispatchCLI([]string{sub, "help"}, strings.NewReader(""), &out, &errBuf)
		if !handled || code != 0 || !strings.Contains(out.String(), "Usage:") {
			t.Fatalf("%s help: handled=%v code=%d out=%q err=%q", sub, handled, code, out.String(), errBuf.String())
		}
	}

	for _, args := range [][]string{{"version"}, {"-v"}, {"--version"}} {
		var out, errBuf bytes.Buffer
		handled, code, _ := dispatchCLI(args, strings.NewReader(""), &out, &errBuf)
		if !handled || code != 0 || !strings.HasPrefix(out.String(), "netpilot ") {
			t.Fatalf("%v: handled=%v code=%d out=%q", args, handled, code, out.String())
		}
	}
}

func TestDispatchCLISecretAndApply(t *testing.T) {
	safeRe := regexp.MustCompile(`^[A-Za-z0-9\-_]+$`)
	hexRe := regexp.MustCompile(`^[0-9a-f]+$`)
	env, dbPath := testCLIEnv(t)

	var out1, out2, errBuf bytes.Buffer
	h1, c1, _ := dispatchCLIWithEnv([]string{"secret"}, strings.NewReader(""), &out1, &errBuf, env)
	h2, c2, _ := dispatchCLIWithEnv([]string{"secret", "-apply", "-db", dbPath}, strings.NewReader(""), &out2, &errBuf, env)
	if !h1 || c1 != 0 || !h2 || c2 != 0 {
		t.Fatalf("secret failed: %v/%d %v/%d stderr=%s", h1, c1, h2, c2, errBuf.String())
	}
	s1 := strings.TrimSpace(out1.String())
	s2 := strings.TrimSpace(out2.String())
	if len(s1) != 32 || !safeRe.MatchString(s1) || s1 == s2 {
		t.Fatalf("unexpected secrets: %q / %q", s1, s2)
	}
	// Core must NOT mutate /etc/freeradius3 even when secret -apply is invoked.
	if _, err := os.Stat(filepath.Join(env.radiusDir, "clients.conf")); !os.IsNotExist(err) {
		t.Fatalf("Core secret -apply must not write clients.conf (belongs in netpilot-radius-bridge)")
	}
	if !strings.Contains(errBuf.String(), "does not modify your RADIUS Server") {
		t.Fatalf("expected client-first ownership notice in stderr, got: %q", errBuf.String())
	}

	var hexOut bytes.Buffer
	_, code, _ := dispatchCLIWithEnv([]string{"secret", "-hex", "48"}, strings.NewReader(""), &hexOut, &errBuf, env)
	hs := strings.TrimSpace(hexOut.String())
	if code != 0 || len(hs) != 48 || !hexRe.MatchString(hs) {
		t.Fatalf("unexpected hex secret code=%d val=%q", code, hs)
	}

	var badOut, badErr bytes.Buffer
	_, badCode, _ := dispatchCLIWithEnv([]string{"secret", "-len", "4"}, strings.NewReader(""), &badOut, &badErr, env)
	if badCode == 0 {
		t.Fatal("expected non-zero exit code for length < 16")
	}
}

func TestDispatchCLIUserSessionVoucherRadius(t *testing.T) {
	env, dbPath := testCLIEnv(t)

	// user add -> list -> passwd -> disable -> enable -> reset
	var out, errBuf bytes.Buffer
	_, code, _ := dispatchCLIWithEnv([]string{"user", "add", "reza", "pw1", "-down", "4096", "-up", "2048", "-quota", "5000", "-expire", "day", "-expire-val", "30", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "Created user reza") {
		t.Fatalf("user add failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"user", "list", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "reza") || !strings.Contains(out.String(), "4096/2048") {
		t.Fatalf("user list unexpected: code=%d out=%q", code, out.String())
	}

	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"user", "passwd", "reza", "pw2", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 {
		t.Fatalf("user passwd failed: code=%d err=%q", code, errBuf.String())
	}

	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := store.GetUserByUsername("reza")
	if err != nil || u.Password != "pw2" {
		t.Fatalf("expected updated password pw2, got %+v err=%v", u, err)
	}
	u.TrafficUsedMB = 1234
	_ = store.UpdateUser(u)
	_ = store.UpsertSession("reza", "aa:bb:cc:dd:ee:01", "192.168.1.50")
	_ = store.Close()

	// session list & kick by IP
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"session", "list", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "192.168.1.50") {
		t.Fatalf("session list unexpected: %q", out.String())
	}
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"session", "kick", "192.168.1.50", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "Disconnected session") {
		t.Fatalf("session kick failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// user reset clears usage
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"user", "reset", "reza", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 {
		t.Fatalf("user reset failed: %s", errBuf.String())
	}

	// voucher gen -> list -> export
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"voucher", "gen", "-count", "3", "-prefix", "CAFE", "-batch", "B1", "-quota", "2000", "-db", dbPath}, nil, &out, &errBuf, env)
	codes := strings.Fields(out.String())
	if code != 0 || len(codes) != 3 || !strings.HasPrefix(codes[0], "CAFE-") {
		t.Fatalf("voucher gen unexpected: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"voucher", "export", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "code,status,batch_label") || !strings.Contains(out.String(), codes[0]) {
		t.Fatalf("voucher export unexpected: %q", out.String())
	}

	// radius sync in Core is disabled (no automatic sync or sync-files suggestion)
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "sync", "-db", dbPath, "-dir", env.radiusDir}, nil, &out, &errBuf, env)
	if code == 0 || !strings.Contains(errBuf.String(), "disabled") || strings.Contains(errBuf.String(), "sync-files") {
		t.Fatalf("expected Core radius sync disabled without sync-files hint, code=%d stderr=%q", code, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(env.radiusDir, "mods-config", "files", "authorize")); !os.IsNotExist(err) {
		t.Fatal("Core radius sync must not write /etc/freeradius3")
	}

	// radius outbox reports empty initialized queue cleanly
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "outbox", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "Pending: 0") {
		t.Fatalf("radius outbox failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// radius check validates Core client configuration without calling radiusd -C
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "check", "-db", dbPath}, nil, &out, &errBuf, env)
	if !strings.Contains(out.String(), "LOCAL client settings") || strings.Contains(out.String(), "sync-files") {
		t.Fatalf("expected radius check to clarify local scope without sync-files hint, out=%q", out.String())
	}
	if !strings.Contains(out.String(), "Core RADIUS Mode:") || !strings.Contains(out.String(), "netpilot-radius-bridge doctor") {
		t.Fatalf("radius check unexpected: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// secret -apply never suggests sync-files
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"secret", "-apply"}, nil, &out, &errBuf, env)
	if code != 0 || strings.Contains(errBuf.String(), "sync-files") || !strings.Contains(errBuf.String(), "client-side credential") {
		t.Fatalf("unexpected secret -apply output: code=%d err=%q", code, errBuf.String())
	}

	// user disable -> del
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"user", "disable", "reza", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 {
		t.Fatalf("user disable failed: %s", errBuf.String())
	}
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"user", "del", "reza", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 {
		t.Fatalf("user del failed: %s", errBuf.String())
	}

	// status runs cleanly against initialized store without error
	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"status", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "Store (") || !strings.Contains(out.String(), "vouchers=3") || !strings.Contains(out.String(), "RADIUS: mode=") {
		t.Fatalf("status unexpected: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestDispatchCLIRadiusModeCoAAndDisconnect(t *testing.T) {
	env, dbPath := testCLIEnv(t)
	var out, errBuf bytes.Buffer

	// radius mode read & validation & update (skipService prevents writing host UCI)
	_, code, _ := dispatchCLIWithEnv([]string{"radius", "mode"}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "mode=") {
		t.Fatalf("radius mode read failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "mode", "bogus"}, nil, &out, &errBuf, env)
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid radius mode, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "mode", "external", "-server", "10.0.0.5", "-auth-port", "18120"}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "mode=external") || !strings.Contains(out.String(), "10.0.0.5:18120") {
		t.Fatalf("radius mode external failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// session list displays SRC / LIMIT / SPEED for remote RADIUS sessions
	store, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpsertSessionMeta(db.Session{
		Username:          "sqluser",
		IP:                "192.168.1.77",
		AuthSource:        "radius",
		DownloadKbps:      8000,
		UploadKbps:        2000,
		TrafficLimitBytes: 5 * 1024 * 1024 * 1024,
	})
	_ = store.Close()

	out.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"session", "list", "-db", dbPath}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "radius") || !strings.Contains(out.String(), "8000/2000") || !strings.Contains(out.String(), "5120") {
		t.Fatalf("session list missing radius columns: code=%d out=%q", code, out.String())
	}

	// radius coa & radius disconnect against real loopback CoA server
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var gotDown atomic.Int64
	var gotLimit atomic.Int64
	srv, err := radius.StartCoAServer(ctx, "127.0.0.1:0", "cli-coa-sec", radius.CoAHandlers{
		OnCoA: func(req radius.CoARequest) bool {
			gotDown.Store(int64(req.DownloadKbps))
			gotLimit.Store(req.TrafficLimitBytes)
			return req.Username == "sqluser"
		},
		OnDisconnect: func(req radius.CoARequest) bool {
			return req.Username == "sqluser"
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "coa", "-addr", srv.Addr(), "-secret", "cli-coa-sec", "-user", "sqluser", "-down", "12000", "-quota", "8192"}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "CoA-ACK") || gotDown.Load() != 12000 || gotLimit.Load() != 8192*1024*1024 {
		t.Fatalf("radius coa failed: code=%d out=%q err=%q down=%d limit=%d", code, out.String(), errBuf.String(), gotDown.Load(), gotLimit.Load())
	}

	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "disconnect", "-addr", srv.Addr(), "-secret", "cli-coa-sec", "-user", "sqluser"}, nil, &out, &errBuf, env)
	if code != 0 || !strings.Contains(out.String(), "Disconnect-ACK") {
		t.Fatalf("radius disconnect ACK failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	_, code, _ = dispatchCLIWithEnv([]string{"radius", "disconnect", "-addr", srv.Addr(), "-secret", "cli-coa-sec", "-user", "nobody"}, nil, &out, &errBuf, env)
	if code != 1 || !strings.Contains(out.String(), "Disconnect-NAK") {
		t.Fatalf("expected NAK exit 1, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestDispatchCLIDaemonPassthroughAndUnknown(t *testing.T) {
	var out, errBuf bytes.Buffer

	handled, _, rem := dispatchCLI([]string{"-listen", ":9090", "-cleanup"}, strings.NewReader(""), &out, &errBuf)
	if handled || len(rem) != 3 {
		t.Fatalf("flags should pass through to daemon: handled=%v rem=%v", handled, rem)
	}

	handled, _, rem = dispatchCLI([]string{"run", "-mode", "hybrid"}, strings.NewReader(""), &out, &errBuf)
	if handled || len(rem) != 2 || rem[0] != "-mode" {
		t.Fatalf("run should strip subcommand and pass flags: handled=%v rem=%v", handled, rem)
	}

	handled, code, _ := dispatchCLI([]string{"boguscmd"}, strings.NewReader(""), &out, &errBuf)
	if !handled || code != 1 || !strings.Contains(errBuf.String(), "Unknown command") {
		t.Fatalf("unknown command mishandled: handled=%v code=%d err=%q", handled, code, errBuf.String())
	}
}
