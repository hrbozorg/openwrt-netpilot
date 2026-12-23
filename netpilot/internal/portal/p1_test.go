package portal

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

func TestLoginRateLimiting(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "rl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.AuthLoginFn = func(username, password string) (string, bool) {
		return "tok1234567890abcdef", username == "root" && password == "good"
	}
	h := srv.Routes()

	for i := 0; i < loginRateMaxFails; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"root","password":"bad"}`))
		req.RemoteAddr = "192.168.1.44:1234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}

	req11 := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"root","password":"good"}`))
	req11.RemoteAddr = "192.168.1.44:1235"
	rec11 := httptest.NewRecorder()
	h.ServeHTTP(rec11, req11)
	if rec11.Code != http.StatusTooManyRequests || rec11.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got %d %v", rec11.Code, rec11.Header())
	}

	// Different IP is unaffected and succeeds cleanly.
	other := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"root","password":"good"}`))
	other.RemoteAddr = "192.168.1.45:1234"
	oRec := httptest.NewRecorder()
	h.ServeHTTP(oRec, other)
	if oRec.Code != http.StatusOK {
		t.Fatalf("other IP expected 200, got %d", oRec.Code)
	}
}

func TestBackupAndRestoreRoundtripAndSafety(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "bk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	u := db.User{Username: "backup_user", Password: "pw1", Enabled: true, DownloadKbps: 4096}
	if err := store.CreateUser(&u); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.DisableAuth = true
	h := srv.Routes()

	// Download backup
	bkReq := httptest.NewRequest(http.MethodGet, "/api/backup", nil)
	bkRec := httptest.NewRecorder()
	h.ServeHTTP(bkRec, bkReq)
	if bkRec.Code != http.StatusOK || !strings.Contains(bkRec.Header().Get("Content-Type"), "gzip") {
		t.Fatalf("backup failed: %d %s", bkRec.Code, bkRec.Header().Get("Content-Type"))
	}
	archive := bkRec.Body.Bytes()

	// Delete user, then restore backup -> user must reappear live without restart!
	if err := store.DeleteUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetUserByUsername("backup_user"); err == nil {
		t.Fatal("expected user deleted before restore")
	}
	rsReq := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(archive))
	rsRec := httptest.NewRecorder()
	h.ServeHTTP(rsRec, rsReq)
	if rsRec.Code != http.StatusOK {
		t.Fatalf("restore failed: %d %s", rsRec.Code, rsRec.Body.String())
	}
	restored, err := store.GetUserByUsername("backup_user")
	if err != nil || restored.DownloadKbps != 4096 {
		t.Fatalf("expected restored user, got %+v err=%v", restored, err)
	}

	// Reject path traversal archive
	var badBuf bytes.Buffer
	gw := gzip.NewWriter(&badBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "../evil.json", Mode: 0600, Size: 2})
	_, _ = tw.Write([]byte("{}"))
	_ = tw.Close()
	_ = gw.Close()
	travReq := httptest.NewRequest(http.MethodPost, "/api/restore", bytes.NewReader(badBuf.Bytes()))
	travRec := httptest.NewRecorder()
	h.ServeHTTP(travRec, travReq)
	if travRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for path traversal archive, got %d %s", travRec.Code, travRec.Body.String())
	}
}

func TestAccessChallengeOTPFlow(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "otp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.DisableAuth = true
	ob, _ := radius.NewAccountingOutbox(store.Dir(), 16)
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error { return nil })
	t.Cleanup(func() { _, _, _ = ob.ProcessDue(radius.ClientConfig{}, 8) })
	srv.Outbox = ob
	srv.RadiusClientFn = func(cfg radius.ClientConfig, username, password, ip, mac string) (radius.AuthReply, error) {
		if username == "otpuser" && password == "firstpass" {
			return radius.AuthReply{
				Challenge:    true,
				ReplyMessage: "Enter 6-digit <OTP>",
				State:        []byte{0xde, 0xad, 0xbe, 0xef},
			}, nil
		}
		return radius.AuthReply{Accepted: false}, nil
	}
	srv.RadiusChallengeFn = func(cfg radius.ClientConfig, username, password, ip, mac string, state []byte) (radius.AuthReply, error) {
		if username == "otpuser" && password == "123456" && bytes.Equal(state, []byte{0xde, 0xad, 0xbe, 0xef}) {
			return radius.AuthReply{Accepted: true, DownloadKbps: 10000}, nil
		}
		return radius.AuthReply{Accepted: false, ReplyMessage: "Wrong OTP"}, nil
	}
	h := srv.Routes()

	// Step 1: initial password returns Access-Challenge redirect
	f1 := url.Values{"username": {"otpuser"}, "password": {"firstpass"}, "tos": {"on"}}
	r1 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(f1.Encode()))
	r1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r1.RemoteAddr = "192.168.1.60:1111"
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	loc := w1.Header().Get("Location")
	if w1.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/portal/login?challenge=") {
		t.Fatalf("expected challenge redirect, got %d %q", w1.Code, loc)
	}
	tok := strings.TrimPrefix(loc, "/portal/login?challenge=")

	// GET challenge page renders escaped prompt (no XSS)
	rGet := httptest.NewRequest(http.MethodGet, loc, nil)
	rGet.RemoteAddr = "192.168.1.60:1112"
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, rGet)
	if wGet.Code != http.StatusOK || !strings.Contains(wGet.Body.String(), "&lt;OTP&gt;") || !strings.Contains(wGet.Body.String(), tok) {
		t.Fatalf("unexpected challenge HTML: %d %s", wGet.Code, wGet.Body.String())
	}

	// Step 2: submit OTP echoing State -> Access-Accept
	f2 := url.Values{"challenge_token": {tok}, "otp": {"123456"}}
	r2 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(f2.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.RemoteAddr = "192.168.1.60:1113"
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusSeeOther || !strings.Contains(w2.Header().Get("Location"), "/portal/status") {
		t.Fatalf("expected /portal/status after OTP, got %d %q", w2.Code, w2.Header().Get("Location"))
	}
	sess, err := store.GetActiveSessionByClient("192.168.1.60", "")
	if err != nil || sess.AuthSource != "radius" || sess.DownloadKbps != 10000 {
		t.Fatalf("unexpected OTP session: %+v err=%v", sess, err)
	}

	// Replaying consumed challenge token must fail with expired redirect
	r3 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(f2.Encode()))
	r3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r3.RemoteAddr = "192.168.1.60:1114"
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if !strings.Contains(w3.Header().Get("Location"), "expired") {
		t.Fatalf("expected expired redirect on token replay, got %q", w3.Header().Get("Location"))
	}
}
