package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netpilot/internal/db"
)

func TestSyncFreeRADIUSConfigAndEscaping(t *testing.T) {
	base := t.TempDir()
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	users := []db.User{
		{
			Username:       "ali",
			Password:       `p@ss"123\ok` + "\n",
			DownloadKbps:   2048,
			UploadKbps:     1024,
			TrafficLimitMB: 5000,
			ExpiresAt:      future,
			Enabled:        true,
		},
		{Username: "pending_u", Password: "secret", Enabled: false},
		{Username: "bad user", Password: "secret", Enabled: true},
	}

	if err := SyncFreeRADIUSConfig(base, "my-strong-secret-1234", users); err != nil {
		t.Fatalf("SyncFreeRADIUSConfig failed: %v", err)
	}
	clientsRaw, err := os.ReadFile(filepath.Join(base, "clients.conf"))
	if err != nil {
		t.Fatalf("read clients.conf: %v", err)
	}
	if !strings.Contains(string(clientsRaw), "secret = my-strong-secret-1234") {
		t.Fatalf("unexpected clients.conf secret: %s", string(clientsRaw))
	}
	dictRaw, err := os.ReadFile(filepath.Join(base, "dictionary"))
	if err != nil || !strings.Contains(string(dictRaw), "ChilliSpot-Max-Total-Octets") {
		t.Fatalf("expected ChilliSpot attribute in dictionary, err=%v", err)
	}
	authRaw, err := os.ReadFile(filepath.Join(base, "mods-config", "files", "authorize"))
	if err != nil {
		t.Fatalf("read authorize: %v", err)
	}
	authStr := string(authRaw)
	if !strings.Contains(authStr, `Cleartext-Password := "p@ss\"123\\ok"`) {
		t.Fatalf("password not escaped cleanly in authorize:\n%s", authStr)
	}
	if !strings.Contains(authStr, "ChilliSpot-Max-Total-Gigawords := 1") || !strings.Contains(authStr, "ChilliSpot-Max-Total-Octets := 947912704") {
		t.Fatalf("expected 64-bit Gigawords+Octets for 5000 MB in authorize:\n%s", authStr)
	}
	if strings.Contains(authStr, "pending_u") || strings.Contains(authStr, "bad user") {
		t.Fatalf("disabled or invalid username leaked into authorize:\n%s", authStr)
	}
}

func TestHasActiveLocalhostClientAndSQLDictionary(t *testing.T) {
	commented := "# client localhost {\n#   ipaddr = 127.0.0.1\n# }\nclient other {\n\tipaddr = 192.168.1.50\n}\n"
	if hasActiveLocalhostClient(commented) {
		t.Fatal("commented ipaddr = 127.0.0.1 must not match active client")
	}
	active := "client local_sql {\n\tipaddr = 127.0.0.1 # inline comment\n}\n"
	if !hasActiveLocalhostClient(active) {
		t.Fatal("expected active ipaddr = 127.0.0.1 to match")
	}

	base := t.TempDir()
	_ = os.MkdirAll(filepath.Join(base, "mods-enabled"), 0755)
	_ = os.WriteFile(filepath.Join(base, "mods-enabled", "sql"), []byte("sql {}\n"), 0644)
	_ = os.WriteFile(filepath.Join(base, "clients.conf"), []byte(commented), 0640)
	if err := SyncFreeRADIUSConfig(base, "strong-secret-0001", nil); err != nil {
		t.Fatalf("SyncFreeRADIUSConfig: %v", err)
	}
	clientsOut, _ := os.ReadFile(filepath.Join(base, "clients.conf"))
	if !strings.Contains(string(clientsOut), "client netpilot_localhost") {
		t.Fatalf("expected fenced localhost client when only commented line existed:\n%s", string(clientsOut))
	}
	dictOut, _ := os.ReadFile(filepath.Join(base, "dictionary"))
	if !strings.Contains(string(dictOut), "Delegated-IPv6-Prefix") {
		t.Fatalf("expected Delegated-IPv6-Prefix when mods-enabled/sql exists:\n%s", string(dictOut))
	}
	if err := EnsureSQLDictionary(base); err != nil {
		t.Fatal(err)
	}
	dictOut2, _ := os.ReadFile(filepath.Join(base, "dictionary"))
	if strings.Count(string(dictOut2), "Delegated-IPv6-Prefix") != 1 {
		t.Fatalf("Delegated-IPv6-Prefix duplicated:\n%s", string(dictOut2))
	}
}

func TestSyncFreeRADIUSNonDestructiveForSQLAndEAP(t *testing.T) {
	base := t.TempDir()
	_ = os.MkdirAll(filepath.Join(base, "sites-enabled"), 0755)
	_ = os.MkdirAll(filepath.Join(base, "mods-enabled"), 0755)
	_ = os.MkdirAll(filepath.Join(base, "mods-config", "files"), 0755)

	customSite := "server default {\n\tauthorize {\n\t\tsql\n\t}\n\taccounting {\n\t\tsql\n\t}\n}\n"
	customClients := "client external_ap {\n\tipaddr = 192.168.1.5\n\tsecret = apsecret\n}\n"
	customAuth := "DEFAULT Auth-Type := Accept\n"
	_ = os.WriteFile(filepath.Join(base, "sites-enabled", "default"), []byte(customSite), 0640)
	_ = os.WriteFile(filepath.Join(base, "sites-enabled", "inner-tunnel"), []byte("server inner-tunnel {}\n"), 0640)
	_ = os.WriteFile(filepath.Join(base, "mods-enabled", "eap"), []byte("eap {}\n"), 0640)
	_ = os.WriteFile(filepath.Join(base, "clients.conf"), []byte(customClients), 0640)
	_ = os.WriteFile(filepath.Join(base, "mods-config", "files", "authorize"), []byte(customAuth), 0640)

	users := []db.User{{Username: "bob", Password: "pw", TrafficLimitMB: 5000, Enabled: true}}
	if err := SyncFreeRADIUSConfig(base, "strong-secret-0001", users); err != nil {
		t.Fatalf("SyncFreeRADIUSConfig: %v", err)
	}
	if err := SyncFreeRADIUSConfig(base, "strong-secret-0002", users); err != nil {
		t.Fatalf("SyncFreeRADIUSConfig 2nd: %v", err)
	}
	gotSite, _ := os.ReadFile(filepath.Join(base, "sites-enabled", "default"))
	if string(gotSite) != customSite {
		t.Fatalf("custom SQL sites-enabled/default was overwritten!\n%s", string(gotSite))
	}
	gotClients, _ := os.ReadFile(filepath.Join(base, "clients.conf"))
	if !strings.Contains(string(gotClients), "external_ap") || !strings.Contains(string(gotClients), "secret = strong-secret-0002") || strings.Contains(string(gotClients), "secret = strong-secret-0001") || !strings.Contains(string(gotClients), "require_message_authenticator = yes") {
		t.Fatalf("unexpected clients.conf:\n%s", string(gotClients))
	}
	gotAuth, _ := os.ReadFile(filepath.Join(base, "mods-config", "files", "authorize"))
	if !strings.Contains(string(gotAuth), "bob") || !strings.Contains(string(gotAuth), "DEFAULT Auth-Type := Accept") {
		t.Fatalf("unexpected authorize:\n%s", string(gotAuth))
	}

	// Verify sync-files CLI command end-to-end against temp store
	storeDir := filepath.Join(t.TempDir(), "data")
	store, err := db.Open(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.CreateUser(&db.User{Username: "carol", Password: "pw3", Enabled: true})
	_ = store.Close()

	// Direct sync-files MUST be disabled; use wizard -apply for approved changes.
	var out, errBuf bytes.Buffer
	rc := dispatch([]string{"sync-files", "-dir", base, "-store", storeDir, "-secret", "sync-strong-secret-9"}, nil, &out, &errBuf)
	if rc == 0 || !strings.Contains(errBuf.String(), "wizard") {
		t.Fatalf("expected direct sync-files to be disabled, rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	// Approved wizard -apply updates managed authorize block while preserving custom entries.
	out.Reset()
	errBuf.Reset()
	rc = dispatch([]string{"wizard", "-dir", base, "-store", storeDir, "-secret", "sync-strong-secret-9", "-apply"}, nil, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("wizard -apply failed rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	gotAuth2, _ := os.ReadFile(filepath.Join(base, "mods-config", "files", "authorize"))
	if !strings.Contains(string(gotAuth2), "carol") || !strings.Contains(string(gotAuth2), "DEFAULT Auth-Type := Accept") {
		t.Fatalf("authorize missing carol or clobbered custom rule after wizard -apply:\n%s", string(gotAuth2))
	}
}

func TestValidateProvisioningSecretRejectsWeakOrDefault(t *testing.T) {
	bad := []string{
		"",
		"   \t\n",
		"netpilot-secret",
		"NETPILOT-SECRET",
		"short-secret",
		"123456789012345",
	}
	for _, s := range bad {
		if _, err := ValidateProvisioningSecret(s); err == nil {
			t.Fatalf("expected error for weak/default secret %q", s)
		} else if len(strings.TrimSpace(s)) > 3 && strings.Contains(err.Error(), strings.TrimSpace(s)) {
			t.Fatalf("error message echoed secret value: %v", err)
		}
	}
	got, err := ValidateProvisioningSecret("valid-strong-secret-2026")
	if err != nil || got != "valid-strong-secret-2026" {
		t.Fatalf("expected valid secret accepted, got %q err=%v", got, err)
	}
}

func TestWizardAndSyncFilesFailClosedOnStoreErrors(t *testing.T) {
	radDir := t.TempDir()
	authPath := filepath.Join(radDir, "mods-config", "files", "authorize")
	if err := os.MkdirAll(filepath.Dir(authPath), 0755); err != nil {
		t.Fatal(err)
	}
	origAuth := []byte("# BEGIN NETPILOT (managed - do not edit this block)\nalice Cleartext-Password := \"pw\"\n# END NETPILOT\n")
	if err := os.WriteFile(authPath, origAuth, 0640); err != nil {
		t.Fatal(err)
	}
	validSec := "strong-wizard-secret-99"

	// 1. Missing store directory -> wizard and sync-files abort with non-zero, authorize untouched.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	var out, errBuf bytes.Buffer
	if rc := dispatch([]string{"wizard", "-dir", radDir, "-store", missingDir, "-secret", validSec}, nil, &out, &errBuf); rc == 0 {
		t.Fatalf("wizard must fail closed on missing store dir; out=%s", out.String())
	}
	if _, statErr := os.Stat(missingDir); !os.IsNotExist(statErr) {
		t.Fatalf("wizard must not create missing store directory")
	}
	if after, _ := os.ReadFile(authPath); !bytes.Equal(after, origAuth) {
		t.Fatalf("authorize modified on missing store dir:\n%s", string(after))
	}

	// 2. Corrupt users.json -> MUST fail closed EVEN with -allow-empty-users!
	corruptDir := filepath.Join(t.TempDir(), "corrupt")
	if err := os.MkdirAll(corruptDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, "users.json"), []byte("{not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"wizard", "-dir", radDir, "-store", corruptDir, "-secret", validSec, "-allow-empty-users"}, nil, &out, &errBuf); rc == 0 {
		t.Fatalf("wizard must fail closed on corrupt users.json even with -allow-empty-users")
	}
	if after, _ := os.ReadFile(authPath); !bytes.Equal(after, origAuth) {
		t.Fatalf("authorize modified on corrupt users.json:\n%s", string(after))
	}

	// 3. Insecure default secret rejected by wizard -apply before touching files.
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"wizard", "-dir", radDir, "-store", missingDir, "-secret", "netpilot-secret", "-allow-empty-users", "-apply"}, nil, &out, &errBuf); rc == 0 {
		t.Fatal("wizard -apply must reject default secret 'netpilot-secret'")
	}
	if after, _ := os.ReadFile(authPath); !bytes.Equal(after, origAuth) {
		t.Fatalf("authorize modified on default secret:\n%s", string(after))
	}

	// 4. Explicit -allow-empty-users + -apply works ONLY when store/users.json is missing.
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"wizard", "-dir", radDir, "-store", missingDir, "-secret", validSec, "-allow-empty-users", "-apply"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("wizard -apply with -allow-empty-users failed rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
}

func TestResolveBridgeDependenciesIsolatesFromCore(t *testing.T) {
	forbidden := map[string]bool{
		"tc-tiny":           true,
		"acme":              true,
		"acme-acmesh":       true,
		"nftables":          true,
		"iptables":          true,
		"luci-base":         true,
		"kmod-sched-core":   true,
		"nftables/iptables": true,
	}
	for _, b := range []string{"files", "sqlite", "mysql", "postgresql"} {
		deps, err := ResolveBridgeDependencies(b, t.TempDir())
		if err != nil {
			t.Fatalf("backend %s failed: %v", b, err)
		}
		foundSQL := false
		for _, d := range deps {
			if forbidden[d.Name] {
				t.Fatalf("Core package %q leaked into Bridge deps for backend %s", d.Name, b)
			}
			if d.Name == "freeradius3-mod-sql" {
				foundSQL = true
			}
			if (d.Name == "freeradius3-mod-chap" || d.Name == "freeradius3-mod-mschap" || d.Name == "freeradius3-mod-expiration") && d.Required {
				t.Fatalf("optional module %s must not be marked required", d.Name)
			}
		}
		if b == "files" && foundSQL {
			t.Fatal("files backend must not require freeradius3-mod-sql")
		}
		if b != "files" && !foundSQL {
			t.Fatalf("backend %s must include freeradius3-mod-sql", b)
		}
	}
	if _, err := ResolveBridgeDependencies("oracle", t.TempDir()); err == nil {
		t.Fatal("expected error for unsupported backend")
	}
}
