package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"netpilot/internal/db"
)

func snapshotTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	snap := map[string][]byte{}
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil {
			return rErr
		}
		data, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		snap[rel] = data
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree %s: %v", root, err)
	}
	return snap
}

func assertSnapshotEqual(t *testing.T, label string, before, after map[string][]byte) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s: file count changed from %d to %d (before=%v after=%v)", label, len(before), len(after), keysOf(before), keysOf(after))
	}
	for k, bv := range before {
		av, ok := after[k]
		if !ok {
			t.Fatalf("%s: file %s disappeared", label, k)
		}
		if !bytes.Equal(bv, av) {
			t.Fatalf("%s: file %s was modified!\nbefore=%q\nafter=%q", label, k, string(bv), string(av))
		}
	}
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func seedCustomRadiusDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "mods-config", "files"), 0755)
	_ = os.MkdirAll(filepath.Join(dir, "sites-enabled"), 0755)
	_ = os.MkdirAll(filepath.Join(dir, "mods-enabled"), 0755)

	_ = os.WriteFile(filepath.Join(dir, "clients.conf"), []byte("client my_ap {\n\tipaddr = 10.0.0.5\n\tsecret = ap-secret\n}\n"), 0640)
	_ = os.WriteFile(filepath.Join(dir, "mods-config", "files", "authorize"), []byte("custom_user Cleartext-Password := \"pw\"\n\tFall-Through = No\n"), 0640)
	_ = os.WriteFile(filepath.Join(dir, "dictionary"), []byte("# custom dictionary\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "sites-enabled", "default.apk-new"), []byte("# user artifact apk-new\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "sites-enabled", "default-opkg"), []byte("# user artifact opkg\n"), 0644)
	return dir
}

func TestBoundaryDirectCommandsAreReadOnlyOrDisabled(t *testing.T) {
	radDir := seedCustomRadiusDir(t)
	storeDir := t.TempDir()
	store, err := db.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.CreateUser(&db.User{Username: "alice", Password: "pw1", Enabled: true})
	_ = store.Close()

	before := snapshotTree(t, radDir)
	validSec := "strong-boundary-secret-123"

	cases := []struct {
		name   string
		args   []string
		wantRC int // -1 means non-zero
	}{
		{"doctor", []string{"doctor", "-dir", radDir}, 0},
		{"doctor -fix-dict", []string{"doctor", "-dir", radDir, "-fix-dict"}, 2},
		{"sync-files", []string{"sync-files", "-dir", radDir, "-store", storeDir, "-secret", validSec}, -1},
		{"sql-init", []string{"sql-init", "-dialect", "sqlite", "-db", filepath.Join(t.TempDir(), "r.db"), "-dir", radDir}, -1},
		{"sync", []string{"sync", "-dialect", "sqlite", "-db", filepath.Join(t.TempDir(), "r.db"), "-store", storeDir}, -1},
		{"wizard plan-only", []string{"wizard", "-dir", radDir, "-store", storeDir, "-secret", validSec}, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := dispatch(tc.args, strings.NewReader("n\n"), &out, &errBuf)
			if tc.wantRC == -1 && rc == 0 {
				t.Fatalf("%s unexpectedly returned 0 (out=%q err=%q)", tc.name, out.String(), errBuf.String())
			} else if tc.wantRC >= 0 && rc != tc.wantRC {
				t.Fatalf("%s returned %d, want %d (out=%q err=%q)", tc.name, rc, tc.wantRC, out.String(), errBuf.String())
			}
			after := snapshotTree(t, radDir)
			assertSnapshotEqual(t, tc.name, before, after)
		})
	}
}

func TestReconcileIsStrictlyReadOnly(t *testing.T) {
	// -print-sql works even without sqlite3 installed and emits guidance note.
	var out, errBuf bytes.Buffer
	if rc := dispatch([]string{"reconcile", "-dialect", "sqlite", "-print-sql", "-max-age", "1h"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("reconcile -print-sql failed rc=%d err=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "READ-ONLY NOTE") || !strings.Contains(out.String(), "UPDATE radacct") {
		t.Fatalf("unexpected -print-sql output:\n%s", out.String())
	}

	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not installed on host; skipping live SQLite read-only radacct test")
	}
	dbPath := filepath.Join(t.TempDir(), "radius.db")
	setupSQL := "CREATE TABLE radacct (radacctid INTEGER PRIMARY KEY, username TEXT, acctsessionid TEXT, nasipaddress TEXT, acctstarttime INTEGER, acctstoptime INTEGER, acctterminatecause TEXT);" +
		"INSERT INTO radacct (username, acctsessionid, nasipaddress, acctstarttime, acctstoptime) VALUES ('alice', 'sid-stale', '192.168.1.1', 1000, NULL);"
	if err := exec.Command("sqlite3", dbPath, setupSQL).Run(); err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"reconcile", "-dialect", "sqlite", "-db", dbPath, "-max-age", "1h"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("reconcile read-only failed rc=%d err=%s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "sid-stale") || !strings.Contains(out.String(), "NOT modified") {
		t.Fatalf("expected stale session reported without modification, got:\n%s", out.String())
	}
	checkOut, err := exec.Command("sqlite3", dbPath, "SELECT COALESCE(acctstoptime, 'NULL') FROM radacct WHERE acctsessionid='sid-stale';").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(checkOut)) != "NULL" {
		t.Fatalf("reconcile illegally modified radacct.acctstoptime: got %q", string(checkOut))
	}
}

func TestWizardApplyPreservesCustomConfigAndArtifacts(t *testing.T) {
	radDir := seedCustomRadiusDir(t)
	users := []db.User{{Username: "bob", Password: "pw2", Enabled: true}}
	rep := RunWizard(WizardOptions{
		RadDir:  radDir,
		Backend: "files",
		Apply:   true,
		Secret:  "strong-boundary-secret-123",
		Users:   users,
		LookPathFn: func(string) (string, error) {
			return "", errors.New("not installed")
		},
	})
	if !rep.Success || !rep.ConfigFixed || !rep.Applied {
		t.Fatalf("expected successful wizard apply, got %+v", rep)
	}
	if rep.ValidationOK || !rep.ValidationSkipped || rep.ValidationStatus != "skipped" {
		t.Fatalf("expected validation skipped (NOT ok) when radiusd absent, got ok=%v skipped=%v status=%q",
			rep.ValidationOK, rep.ValidationSkipped, rep.ValidationStatus)
	}
	if rep.BackupDir == "" {
		t.Fatal("expected backup dir recorded")
	}

	// User-owned apk-new / opkg artifacts MUST NOT be deleted.
	for _, art := range []string{"default.apk-new", "default-opkg"} {
		if _, err := os.Stat(filepath.Join(radDir, "sites-enabled", art)); err != nil {
			t.Fatalf("user-owned artifact %s was deleted or missing: %v", art, err)
		}
	}

	// Custom client and custom authorize entries remain intact outside managed blocks.
	clientsRaw, _ := os.ReadFile(filepath.Join(radDir, "clients.conf"))
	if !strings.Contains(string(clientsRaw), "client my_ap") || !strings.Contains(string(clientsRaw), "client netpilot_localhost") {
		t.Fatalf("clients.conf lost custom client or missed managed block:\n%s", string(clientsRaw))
	}
	authRaw, _ := os.ReadFile(filepath.Join(radDir, "mods-config", "files", "authorize"))
	if !strings.Contains(string(authRaw), `custom_user Cleartext-Password := "pw"`) || !strings.Contains(string(authRaw), "bob") {
		t.Fatalf("authorize lost custom user or missed managed block:\n%s", string(authRaw))
	}
}

func TestWizardRollbackOnValidationAndRestartFailure(t *testing.T) {
	for _, mode := range []string{"validate-fail", "restart-fail"} {
		t.Run(mode, func(t *testing.T) {
			radDir := seedCustomRadiusDir(t)
			before := snapshotTree(t, radDir)

			rep := RunWizard(WizardOptions{
				RadDir:         radDir,
				Backend:        "files",
				Apply:          true,
				RestartRadiusd: mode == "restart-fail",
				Secret:         "strong-boundary-secret-123",
				Users:          []db.User{{Username: "bob", Password: "pw2", Enabled: true}},
				LookPathFn: func(name string) (string, error) {
					if name == "radiusd" {
						return "/usr/sbin/radiusd", nil
					}
					return "", errors.New("not found")
				},
				ExecFn: func(name string, args ...string) ([]byte, error) {
					if mode == "validate-fail" && strings.Contains(name, "radiusd") && len(args) >= 3 && args[0] == "-d" && args[1] == radDir && args[2] == "-C" {
						return []byte("syntax error"), errors.New("exit status 1")
					}
					if mode == "restart-fail" && name == "/etc/init.d/radiusd" {
						return []byte("service failed"), errors.New("exit status 1")
					}
					return []byte("ok"), nil
				},
			})

			if rep.Success || rep.ConfigFixed || !rep.FilesRolledBack || !rep.FullRollback || !rep.RolledBack {
				t.Fatalf("expected failure + full file rollback, got %+v", rep)
			}
			// Remove backup dir before comparing original files byte-for-byte.
			if rep.BackupDir != "" {
				if _, err := os.Stat(rep.BackupDir); err != nil {
					t.Fatalf("backup dir missing after rollback: %v", err)
				}
				_ = os.RemoveAll(rep.BackupDir)
			}
			after := snapshotTree(t, radDir)
			assertSnapshotEqual(t, mode, before, after)
		})
	}
}

func TestReadErrorsNeverTreatedAsEmptyAndUnsafeSecretsRejected(t *testing.T) {
	// Directory where clients.conf / authorize / dictionary expected triggers non-ENOENT read error.
	for _, rel := range []string{"clients.conf", "dictionary", filepath.Join("mods-config", "files", "authorize")} {
		dir := t.TempDir()
		badPath := filepath.Join(dir, rel)
		if err := os.MkdirAll(badPath, 0755); err != nil {
			t.Fatal(err)
		}
		if err := SyncFreeRADIUSConfig(dir, "strong-boundary-secret-123", nil); err == nil {
			t.Fatalf("expected read error for directory-at-path %s", rel)
		}
		if _, err := BuildWizardPlan(WizardOptions{RadDir: dir, Backend: "files"}); err == nil {
			t.Fatalf("expected BuildWizardPlan error for directory-at-path %s", rel)
		}
	}

	unsafe := []string{
		"secret with spaces 123",
		"secret\"with\"quotes123",
		"secret\\with\\slash123",
		"secret\nwithnewline123",
		"secret#withcomment123",
		"secret\twith\ttab123",
	}
	for _, s := range unsafe {
		if _, err := ValidateProvisioningSecret(s); err == nil {
			t.Fatalf("expected unsafe secret %q rejected", s)
		}
	}
}

func TestWizardPreservesPackageCreatedDefaultsOnRollback(t *testing.T) {
	radDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(radDir, "sites-enabled"), 0755)
	_ = os.MkdirAll(filepath.Join(radDir, "mods-config", "files"), 0755)
	// Existing user files before package install.
	origClients := []byte("client user_custom {\n\tipaddr = 10.1.1.1\n\tsecret = keepme\n}\n")
	if err := os.WriteFile(filepath.Join(radDir, "clients.conf"), origClients, 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(radDir, "sites-enabled", "default.apk-new"), []byte("# apk-new\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(radDir, "sites-enabled", "default-opkg"), []byte("# opkg\n"), 0644); err != nil {
		t.Fatal(err)
	}

	pkgDefaults := map[string][]byte{
		filepath.Join(radDir, "dictionary"):                        []byte("# pkg default dictionary\n"),
		filepath.Join(radDir, "sites-enabled", "default"):          []byte("# pkg default site\nserver default {}\n"),
		filepath.Join(radDir, "mods-config", "files", "authorize"): []byte("# pkg default authorize\n"),
	}

	var validateArgs []string
	installed := false
	rep := RunWizard(WizardOptions{
		RadDir:         radDir,
		Backend:        "files",
		InstallMissing: true,
		Apply:          true,
		Secret:         "strong-boundary-secret-123",
		Users:          []db.User{{Username: "bob", Password: "pw2", Enabled: true}},
		LookPathFn: func(name string) (string, error) {
			if name == "radiusd" && installed {
				return "/usr/sbin/radiusd", nil
			}
			return "", errors.New("not installed")
		},
		ExecFn: func(name string, args ...string) ([]byte, error) {
			if (name == "apk" || name == "opkg") && len(args) > 0 && (args[0] == "add" || args[0] == "install") {
				installed = true
				for p, data := range pkgDefaults {
					if err := os.WriteFile(p, data, 0640); err != nil {
						return nil, err
					}
				}
				return []byte("installed"), nil
			}
			if strings.Contains(name, "radiusd") {
				validateArgs = append([]string{name}, args...)
				return []byte("validation failed"), errors.New("exit status 1")
			}
			return []byte("ok"), nil
		},
	})

	if rep.Success || rep.ConfigFixed {
		t.Fatalf("expected wizard failure, got %+v", rep)
	}
	if !rep.FilesRolledBack || rep.FullRollback || rep.RolledBack {
		t.Fatalf("expected FilesRolledBack=true, FullRollback=false, RolledBack=false (irreversible pkg install), got %+v", rep)
	}
	if len(rep.IrreversibleOps) == 0 || !strings.Contains(strings.Join(rep.IrreversibleOps, " "), "package") {
		t.Fatalf("expected package listed in IrreversibleOps, got %+v", rep.IrreversibleOps)
	}
	if joined := strings.Join(validateArgs, " "); !strings.Contains(joined, "-d "+radDir+" -C") {
		t.Fatalf("expected radiusd validated with -d %s -C, got %q", radDir, joined)
	}
	// Existing user file restored byte-for-byte.
	if got, _ := os.ReadFile(filepath.Join(radDir, "clients.conf")); !bytes.Equal(got, origClients) {
		t.Fatalf("existing user clients.conf not restored:\n%s", string(got))
	}
	// Package-created default files MUST survive rollback intact.
	for p, want := range pkgDefaults {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("package-created default %s was deleted on rollback: %v", p, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("package-created default %s not restored to default:\nwant=%q\ngot=%q", p, string(want), string(got))
		}
	}
	// User-owned apk-new / opkg artifacts survive.
	for _, art := range []string{"default.apk-new", "default-opkg"} {
		if _, err := os.Stat(filepath.Join(radDir, "sites-enabled", art)); err != nil {
			t.Fatalf("artifact %s missing: %v", art, err)
		}
	}
}

func TestExportWritesStdoutOnlyAndRejectsOutFlag(t *testing.T) {
	storeDir := t.TempDir()
	store, err := db.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.CreateUser(&db.User{Username: "alice", Password: "pw1", DownloadKbps: 2048, Enabled: true})
	_ = store.Close()

	radDir := seedCustomRadiusDir(t)
	authPath := filepath.Join(radDir, "mods-config", "files", "authorize")
	origAuth, _ := os.ReadFile(authPath)
	symlinkPath := filepath.Join(t.TempDir(), "auth-link")
	_ = os.Symlink(authPath, symlinkPath)

	// -out MUST be rejected for direct paths AND symlinks.
	for _, target := range []string{authPath, symlinkPath, filepath.Join(t.TempDir(), "out.sql")} {
		var out, errBuf bytes.Buffer
		rc := dispatch([]string{"export", "-format", "authorize", "-store", storeDir, "-out", target}, nil, &out, &errBuf)
		if rc == 0 {
			t.Fatalf("expected export -out %s rejected", target)
		}
	}
	if after, _ := os.ReadFile(authPath); !bytes.Equal(after, origAuth) {
		t.Fatalf("authorize modified by export -out")
	}

	// Stdout export still works for sql, csv, and authorize.
	for _, tc := range []struct {
		format string
		want   string
	}{
		{"sql", "INSERT INTO radcheck"},
		{"csv", "username,password"},
		{"authorize", "alice Cleartext-Password"},
	} {
		var out, errBuf bytes.Buffer
		rc := dispatch([]string{"export", "-format", tc.format, "-store", storeDir}, nil, &out, &errBuf)
		if rc != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("export %s failed rc=%d out=%q err=%q", tc.format, rc, out.String(), errBuf.String())
		}
		if tc.format == "sql" && strings.Contains(out.String(), "DELETE FROM") {
			t.Fatalf("default sql export must be non-destructive (no DELETE):\n%s", out.String())
		}
	}
}

func TestDoctorPassesSelectedDirToRadiusd(t *testing.T) {
	radDir := seedCustomRadiusDir(t)
	origLook := doctorLookPathFn
	origExec := doctorExecFn
	defer func() {
		doctorLookPathFn = origLook
		doctorExecFn = origExec
	}()

	var gotArgs []string
	doctorLookPathFn = func(name string) (string, error) {
		if name == "radiusd" {
			return "/usr/sbin/radiusd", nil
		}
		return "", errors.New("not found")
	}
	doctorExecFn = func(name string, args ...string) ([]byte, error) {
		gotArgs = append([]string{name}, args...)
		return []byte("ok"), nil
	}

	var out, errBuf bytes.Buffer
	if rc := dispatch([]string{"doctor", "-dir", radDir}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("doctor failed rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "-d "+radDir+" -C") {
		t.Fatalf("expected doctor to run radiusd -d %s -C, got %q", radDir, joined)
	}
}

func TestSQLUserImportNonDestructiveAndScopedReplace(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not installed on host; skipping live SQLite import conflict test")
	}
	dbPath := filepath.Join(t.TempDir(), "radius.db")
	schema := `
CREATE TABLE radcheck (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT);
CREATE TABLE radreply (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, attribute TEXT, op TEXT, value TEXT);
INSERT INTO radcheck (username, attribute, op, value) VALUES ('alice', 'Cleartext-Password', ':=', 'oldpw');
INSERT INTO radreply (username, attribute, op, value) VALUES ('alice', 'Reply-Message', ':=', 'Welcome VIP');
INSERT INTO radreply (username, attribute, op, value) VALUES ('alice', 'Tunnel-Private-Group-Id', ':=', '100');
INSERT INTO radreply (username, attribute, op, value) VALUES ('alice', 'Session-Timeout', ':=', '3600');
INSERT INTO radreply (username, attribute, op, value) VALUES ('alice', 'Vendor-Custom-Attr', ':=', 'keep-this');
INSERT INTO radcheck (username, attribute, op, value) VALUES ('other', 'Cleartext-Password', ':=', 'otherpw');
`
	if err := exec.Command("sqlite3", dbPath, schema).Run(); err != nil {
		t.Fatalf("seed sqlite: %v", err)
	}

	radDir := seedCustomRadiusDir(t)
	users := []db.User{{Username: "alice", Password: "newpw", DownloadKbps: 5000, Enabled: true}}
	baseOpts := WizardOptions{
		RadDir:         radDir,
		Backend:        "sqlite",
		DBName:         dbPath,
		ImportUsersSQL: true,
		Apply:          true,
		Secret:         "strong-boundary-secret-123",
		Users:          users,
		LookPathFn:     func(string) (string, error) { return "", errors.New("not installed") },
	}

	// 1. Plan MUST detect collision and custom attrs.
	plan, err := BuildWizardPlan(baseOpts)
	if err != nil {
		t.Fatal(err)
	}
	joinedConflicts := strings.Join(plan.Conflicts, "\n")
	if !strings.Contains(joinedConflicts, "alice") || !strings.Contains(joinedConflicts, "custom=true") || !strings.Contains(joinedConflicts, "SKIPPED") {
		t.Fatalf("expected collision warning for alice with custom attrs, got:\n%s", joinedConflicts)
	}

	// 2. Default apply (ReplaceManagedAttrs=false) MUST leave ALL existing rows intact.
	rep1 := RunWizard(baseOpts)
	if !rep1.Success {
		t.Fatalf("default sql import failed: %+v", rep1)
	}
	pw1, _ := exec.Command("sqlite3", dbPath, "SELECT value FROM radcheck WHERE username='alice' AND attribute='Cleartext-Password';").Output()
	if strings.TrimSpace(string(pw1)) != "oldpw" {
		t.Fatalf("default non-destructive import overwrote alice password: %q", string(pw1))
	}

	// 3. Explicit ReplaceManagedAttrs=true replaces ONLY NetPilot-managed attrs; custom attrs & other user untouched.
	baseOpts.ReplaceManagedAttrs = true
	rep2 := RunWizard(baseOpts)
	if !rep2.Success {
		t.Fatalf("scoped replace sql import failed: %+v", rep2)
	}
	pw2, _ := exec.Command("sqlite3", dbPath, "SELECT value FROM radcheck WHERE username='alice' AND attribute='Cleartext-Password';").Output()
	if strings.TrimSpace(string(pw2)) != "newpw" {
		t.Fatalf("expected alice password updated to newpw, got %q", string(pw2))
	}
	replyOut, _ := exec.Command("sqlite3", dbPath, "SELECT attribute || '=' || value FROM radreply WHERE username='alice' ORDER BY attribute;").Output()
	replyStr := string(replyOut)
	for _, want := range []string{
		"Reply-Message=Welcome VIP",
		"Tunnel-Private-Group-Id=100",
		"Session-Timeout=3600",
		"Vendor-Custom-Attr=keep-this",
		"WISPr-Bandwidth-Max-Down=5000000",
	} {
		if !strings.Contains(replyStr, want) {
			t.Fatalf("missing preserved/updated attribute %q in radreply:\n%s", want, replyStr)
		}
	}
	otherPW, _ := exec.Command("sqlite3", dbPath, "SELECT value FROM radcheck WHERE username='other';").Output()
	if strings.TrimSpace(string(otherPW)) != "otherpw" {
		t.Fatalf("unrelated user 'other' modified: %q", string(otherPW))
	}
}

func TestWizardSQLSchemaPartialFailureReportedTruthfully(t *testing.T) {
	radDir := seedCustomRadiusDir(t)
	schemaFile := filepath.Join(t.TempDir(), "schema.sql")
	_ = os.WriteFile(schemaFile, []byte("CREATE TABLE t (id INT); BAD SQL;"), 0644)
	dbPath := filepath.Join(t.TempDir(), "r.db")

	rep := RunWizard(WizardOptions{
		RadDir:     radDir,
		Backend:    "sqlite",
		DBName:     dbPath,
		SchemaFile: schemaFile,
		SQLInit:    true,
		Apply:      true,
		Secret:     "strong-boundary-secret-123",
		LookPathFn: func(string) (string, error) { return "", errors.New("not installed") },
		ExecStdinFn: func(string, []string, string) ([]byte, error) {
			return []byte("syntax error near BAD"), errors.New("exit status 1")
		},
	})
	if rep.Success || !rep.FilesRolledBack || rep.FullRollback || rep.RolledBack {
		t.Fatalf("expected partial irreversible rollback reporting on schema failure, got %+v", rep)
	}
	if len(rep.IrreversibleOps) == 0 || !strings.Contains(strings.Join(rep.IrreversibleOps, " "), "partial") {
		t.Fatalf("expected partial sql-schema in IrreversibleOps, got %+v", rep.IrreversibleOps)
	}
	if !strings.Contains(strings.Join(rep.Messages, " "), "partial") {
		t.Fatalf("expected user-facing message to warn partial DB changes may remain, got %+v", rep.Messages)
	}
}
