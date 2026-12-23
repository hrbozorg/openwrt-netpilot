package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netpilot/internal/db"
)

func TestSQLQuoteAndInjectionSafety(t *testing.T) {
	in := "o'reilly\\'; DROP TABLE radcheck;--\n\x00"
	pg := SQLQuote("postgresql", in)
	if strings.ContainsRune(pg, 0) {
		t.Fatalf("NUL byte leaked in postgresql quote: %q", pg)
	}
	if !strings.HasPrefix(pg, "'o''reilly") {
		t.Fatalf("unexpected postgresql quote: %s", pg)
	}
	my := SQLQuote("mysql", in)
	if !strings.Contains(my, `\\`) || !strings.Contains(my, `''`) || !strings.Contains(my, `\n`) {
		t.Fatalf("mysql escaping incomplete: %s", my)
	}
}

func TestGenerateUserSQLGigawordsAndDisabled(t *testing.T) {
	users := []db.User{
		{
			Username:       "alice",
			Password:       "p'ass\\1",
			Enabled:        true,
			DownloadKbps:   12000,
			UploadKbps:     4000,
			TrafficLimitMB: 5000, // 5242880000 bytes -> Gigawords=1, Octets=947912704
			ExpiresAt:      "2027-01-15T10:20:30Z",
			OutgoingIface:  "wg0",
		},
		{
			Username: "bob",
			Password: "secret",
			Enabled:  false,
		},
		{
			Username: "bad user",
			Password: "x",
			Enabled:  true,
		},
	}

	sqlOut, cnt := GenerateUserSQL(users, "mysql", false, true)
	if cnt != 1 {
		t.Fatalf("expected 1 enabled user, got %d", cnt)
	}
	if !strings.HasPrefix(sqlOut, "-- Generated") || !strings.Contains(sqlOut, "START TRANSACTION;") || !strings.Contains(sqlOut, "COMMIT;") {
		t.Fatalf("missing transaction wrapper:\n%s", sqlOut)
	}
	for _, want := range []string{
		"DELETE FROM radcheck WHERE username = 'alice' AND attribute IN ('Cleartext-Password', 'Expiration', 'Auth-Type');",
		"DELETE FROM radreply WHERE username = 'alice' AND attribute IN ('WISPr-Bandwidth-Max-Down', 'WISPr-Bandwidth-Max-Up', 'ChilliSpot-Max-Total-Octets', 'ChilliSpot-Max-Total-Gigawords', 'Filter-Id', 'Fall-Through');",
		`'p''ass\\1'`,
		"'Expiration', ':=', '15 Jan 2027 10:20:30'",
		"'WISPr-Bandwidth-Max-Down', ':=', '12000000'",
		"'WISPr-Bandwidth-Max-Up', ':=', '4000000'",
		"'ChilliSpot-Max-Total-Octets', ':=', '947912704'",
		"'ChilliSpot-Max-Total-Gigawords', ':=', '1'",
		"'Filter-Id', ':=', 'wg0'",
		"'Fall-Through', '=', 'No'",
	} {
		if !strings.Contains(sqlOut, want) {
			t.Fatalf("missing %s in SQL:\n%s", want, sqlOut)
		}
	}
	if strings.Contains(sqlOut, "bob") || strings.Contains(sqlOut, "bad user") {
		t.Fatalf("unexpected disabled/invalid user included:\n%s", sqlOut)
	}

	sqlWithDis, cnt2 := GenerateUserSQL(users, "sqlite", true, false)
	if cnt2 != 2 {
		t.Fatalf("expected 2 users with includeDisabled=true, got %d", cnt2)
	}
	if !strings.Contains(sqlWithDis, "BEGIN;") || !strings.Contains(sqlWithDis, "'Auth-Type', ':=', 'Reject'") {
		t.Fatalf("missing BEGIN or Auth-Type Reject:\n%s", sqlWithDis)
	}
	if strings.Contains(sqlWithDis, "DELETE FROM radcheck") {
		t.Fatalf("replace=false must not emit DELETE:\n%s", sqlWithDis)
	}
}

func TestGenerateAuthorizeAndCSVRoundtrip(t *testing.T) {
	orig := []db.User{
		{
			Username:       "reza",
			Password:       `a"b\c`,
			Enabled:        true,
			DownloadKbps:   8000,
			UploadKbps:     2000,
			TrafficLimitMB: 5000,
			ExpiresAt:      "2027-02-01T00:00:00Z",
			OutgoingIface:  "eth1",
			KillSwitch:     true,
		},
	}

	authTxt, cnt := GenerateAuthorizeFile(orig, false)
	if cnt != 1 || !strings.Contains(authTxt, `ChilliSpot-Max-Total-Gigawords := 1`) || !strings.Contains(authTxt, `Filter-Id := "eth1"`) {
		t.Fatalf("unexpected authorize output:\n%s", authTxt)
	}

	var buf bytes.Buffer
	csvCnt, err := ExportUsersCSV(&buf, orig, false)
	if err != nil || csvCnt != 1 {
		t.Fatalf("ExportUsersCSV failed: cnt=%d err=%v", csvCnt, err)
	}
	parsed, err := ParseUsersCSV(&buf)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("ParseUsersCSV failed: len=%d err=%v", len(parsed), err)
	}
	if parsed[0].Username != "reza" || parsed[0].Password != `a"b\c` || parsed[0].TrafficLimitMB != 5000 || !parsed[0].KillSwitch {
		t.Fatalf("roundtrip mismatch: %+v", parsed[0])
	}
}

func TestCLIImportExportDryRunAndDoctorFixDict(t *testing.T) {
	tmp := t.TempDir()
	storeDir := filepath.Join(tmp, "data")
	csvPath := filepath.Join(tmp, "users.csv")
	radDir := filepath.Join(tmp, "freeradius3")
	if err := os.MkdirAll(radDir, 0755); err != nil {
		t.Fatal(err)
	}

	csvContent := "username,password,download_kbps,upload_kbps,traffic_limit_mb,enabled,outgoing_iface\n" +
		"ali,pass1,4096,2048,5000,true,wg0\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if rc := dispatch([]string{"import", "-file", csvPath, "-store", storeDir, "-dry-run"}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("import dry-run failed (%d): %s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "Validated 1 user") {
		t.Fatalf("unexpected dry-run output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"import", "-file", csvPath, "-store", storeDir}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("import failed (%d): %s", rc, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"export", "-format", "sql", "-dialect", "postgresql", "-store", storeDir}, nil, &out, &errBuf); rc != 0 {
		t.Fatalf("export failed (%d): %s", rc, errBuf.String())
	}
	if !strings.Contains(out.String(), "ChilliSpot-Max-Total-Gigawords") || !strings.Contains(out.String(), "'ali'") {
		t.Fatalf("unexpected export SQL:\n%s", out.String())
	}

	// Direct sync and sql-init MUST be disabled outside Wizard.
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"sync", "-dialect", "sqlite", "-db", filepath.Join(tmp, "r.db"), "-store", storeDir, "-dry-run"}, nil, &out, &errBuf); rc == 0 || !strings.Contains(errBuf.String(), "disabled") {
		t.Fatalf("expected direct sync disabled, rc=%d err=%q", rc, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"sql-init", "-dialect", "mysql", "-host", "10.0.0.2", "-user", "radius", "-db", "radius", "-dir", radDir, "-dry-run"}, nil, &out, &errBuf); rc == 0 || !strings.Contains(errBuf.String(), "disabled") {
		t.Fatalf("expected direct sql-init disabled, rc=%d err=%q", rc, errBuf.String())
	}

	// doctor -fix-dict MUST be rejected and leave dictionary untouched.
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"doctor", "-dir", radDir, "-fix-dict"}, nil, &out, &errBuf); rc == 0 || !strings.Contains(errBuf.String(), "read-only") {
		t.Fatalf("expected doctor -fix-dict rejected, rc=%d err=%q", rc, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(radDir, "dictionary")); !os.IsNotExist(err) {
		t.Fatal("doctor -fix-dict must not create or modify dictionary")
	}

	// Read-only doctor succeeds and reports missing dictionary attributes without writing.
	out.Reset()
	errBuf.Reset()
	if rc := dispatch([]string{"doctor", "-dir", radDir}, nil, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "LOCAL") || !strings.Contains(out.String(), "[MISSING]") {
		t.Fatalf("read-only doctor failed (%d): %s %s", rc, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(radDir, "dictionary")); !os.IsNotExist(err) {
		t.Fatal("doctor must not create or modify dictionary")
	}

	// acct_unique warning when SQL is active without acct_unique, and [OK] once enabled.
	_ = os.MkdirAll(filepath.Join(radDir, "mods-enabled"), 0755)
	_ = os.MkdirAll(filepath.Join(radDir, "sites-enabled"), 0755)
	_ = os.WriteFile(filepath.Join(radDir, "mods-enabled", "sql"), []byte("sql {}\n"), 0644)
	_ = os.WriteFile(filepath.Join(radDir, "sites-enabled", "default"), []byte("server default {\n\taccounting {\n\t\tsql\n\t}\n}\n"), 0644)
	var auBuf bytes.Buffer
	checkAcctUnique(radDir, &auBuf)
	if !strings.Contains(auBuf.String(), "[WARN") || !strings.Contains(auBuf.String(), "acct_unique") {
		t.Fatalf("expected acct_unique warning, got:\n%s", auBuf.String())
	}
	_ = os.WriteFile(filepath.Join(radDir, "sites-enabled", "default"), []byte("server default {\n\tpreacct {\n\t\tacct_unique\n\t}\n}\n"), 0644)
	auBuf.Reset()
	checkAcctUnique(radDir, &auBuf)
	if !strings.Contains(auBuf.String(), "[OK") {
		t.Fatalf("expected acct_unique OK, got:\n%s", auBuf.String())
	}
}

func TestPhase2ParseRADRowsAndReconcileSQL(t *testing.T) {
	rc := strings.Join([]string{
		"alice\tCleartext-Password\t:=\tsec1",
		"alice\tExpiration\t:=\t01 Jun 2027 00:00:00",
		"bob\tCleartext-Password\t:=\tsec2",
		"bob\tAuth-Type\t:=\tReject",
	}, "\n")
	rr := strings.Join([]string{
		"alice\tWISPr-Bandwidth-Max-Down\t:=\t12000000",
		"alice\tWISPr-Bandwidth-Max-Up\t:=\t4000000",
		"alice\tChilliSpot-Max-Total-Octets\t:=\t947912704",
		"alice\tChilliSpot-Max-Total-Gigawords\t:=\t1",
		"alice\tFilter-Id\t:=\twg0",
		"bob\tMikroTik-Rate-Limit\t:=\t2M/8M",
	}, "\n")
	users := ParseRADRowsToUsers(rc, rr)
	if len(users) != 2 {
		t.Fatalf("expected 2 pulled users, got %d: %+v", len(users), users)
	}
	if users[0].Username != "alice" || !users[0].Enabled || users[0].DownloadKbps != 12000 || users[0].UploadKbps != 4000 || users[0].TrafficLimitMB != 5000 || users[0].OutgoingIface != "wg0" {
		t.Fatalf("unexpected alice: %+v", users[0])
	}
	if users[1].Username != "bob" || users[1].Enabled || users[1].DownloadKbps != 8000 || users[1].UploadKbps != 2000 {
		t.Fatalf("unexpected bob: %+v", users[1])
	}

	for _, d := range []string{"sqlite", "mysql", "postgresql"} {
		q := BuildReconcileSQL(d, 12*60*60*1e9, "NAS-Reboot")
		if !strings.Contains(q, "UPDATE radacct SET acctstoptime") || !strings.Contains(q, "43200") {
			t.Fatalf("unexpected reconcile SQL for %s: %s", d, q)
		}
	}
}
