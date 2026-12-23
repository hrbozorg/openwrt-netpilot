package portal

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

func TestCoreOperationsNeverMutateRADIUSServerConfig(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	radDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(radDir, "mods-config", "files"), 0755)
	files := map[string][]byte{
		filepath.Join(radDir, "clients.conf"):                      []byte("client orig {\n\tipaddr = 10.0.0.2\n}\n"),
		filepath.Join(radDir, "mods-config", "files", "authorize"): []byte("orig_user Cleartext-Password := \"pw\"\n"),
		filepath.Join(radDir, "dictionary"):                        []byte("# orig dict\n"),
	}
	for p, content := range files {
		if err := os.WriteFile(p, content, 0640); err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "managed"
	srv.RadiusServer = "127.0.0.1"
	srv.DisableAuth = true
	ob, _ := radius.NewAccountingOutbox(store.Dir(), 16)
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error { return nil })
	srv.Outbox = ob

	// 1. POST /api/wizard returns 501 and does not touch RADIUS config.
	rr := httptest.NewRecorder()
	srv.handleWizard(rr, httptest.NewRequest(http.MethodPost, "/api/wizard", nil))
	if rr.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 from POST /api/wizard, got %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "sync-files") || strings.Contains(rr.Body.String(), "-fix-dict") {
		t.Fatalf("POST /api/wizard still references forbidden direct mutation commands: %s", rr.Body.String())
	}

	// 2. Startup recovery, user lifecycle, logout, and Outbox processing.
	srv.restoreActiveSessions()
	u := &db.User{Username: "alice", Password: "pw", Enabled: true}
	if err := store.CreateUser(u); err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpsertSessionMeta(db.Session{Username: "alice", IP: "192.168.1.50", AuthSource: "radius", AcctSessionID: "sid-b1"})
	reqLogout := httptest.NewRequest(http.MethodGet, "/portal/logout", nil)
	reqLogout.RemoteAddr = "192.168.1.50:12345"
	srv.handlePortalLogout(httptest.NewRecorder(), reqLogout)
	_, _, _ = ob.ProcessDue(srv.radiusClientConfig(), 8)
	_ = store.DeleteUser(u.ID)
	time.Sleep(30 * time.Millisecond)

	// 3. Verify every RADIUS config file stayed byte-for-byte identical.
	for p, want := range files {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("missing %s: %v", p, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("Core operation mutated %s!\nwant=%q\ngot=%q", p, string(want), string(got))
		}
	}
}
