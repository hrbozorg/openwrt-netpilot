package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
	"netpilot/internal/uci"
)

func TestNewCaptiveFeaturesEndToEnd(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "features.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "test-secret", t.TempDir())
	srv.Mode = "captive_portal"
	srv.DisableAuth = true
	srv.ListenPort = "8085"
	srv.SystemInfoFn = func() uci.SystemInfo {
		return uci.SystemInfo{Hostname: "GameLand", Description: "Cafe Game WiFi"}
	}
	h := srv.Routes()

	// 1. Portal settings (RTL, branding, ToS, idle timeout, MAC cookie)
	psBody := `{"lang":"fa","dir":"rtl","brand_color":"#ff5500","welcome_text":"Welcome Cafe","tos_enabled":true,"tos_text":"Accept rules","idle_timeout_min":15,"mac_cookie_enabled":true,"mac_cookie_timeout_min":60}`
	req := httptest.NewRequest(http.MethodPut, "/api/portal-settings", strings.NewReader(psBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/portal-settings = %d (%s)", rec.Code, rec.Body.String())
	}

	// Verify RTL + brand color + ToS rendered on /portal
	pReq := httptest.NewRequest(http.MethodGet, "/portal", nil)
	pRec := httptest.NewRecorder()
	h.ServeHTTP(pRec, pReq)
	pBody := pRec.Body.String()
	for _, want := range []string{`dir="rtl"`, `lang="fa"`, "#ff5500", "Welcome Cafe", "Accept rules", "GameLand", "/portal/voucher"} {
		if !strings.Contains(pBody, want) {
			t.Fatalf("/portal missing %q", want)
		}
	}

	// 2. Unauthenticated OS captive probes MUST return 302 Found to router portal URL with no-cache headers
	for _, probePath := range []string{"/connecttest.txt", "/ncsi.txt", "/redirect", "/generate_204", "/gen_204", "/hotspot-detect.html", "/library/test/success.html"} {
		prU := httptest.NewRequest(http.MethodGet, probePath, nil)
		prU.Host = "www.msftconnecttest.com"
		prU.RemoteAddr = "192.168.1.99:5555"
		prURec := httptest.NewRecorder()
		h.ServeHTTP(prURec, prU)
		if prURec.Code != http.StatusFound {
			t.Fatalf("unauth %s status = %d, want 302", probePath, prURec.Code)
		}
		loc := prURec.Header().Get("Location")
		if !strings.HasSuffix(loc, ":8085/portal") || strings.Contains(loc, "msftconnecttest.com") {
			t.Fatalf("unauth %s Location = %q, want router LAN portal URL", probePath, loc)
		}
		if !strings.Contains(prURec.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("unauth %s missing Cache-Control: no-store", probePath)
		}
	}

	// 2b. RFC 8908 /captive-api when unauthenticated -> captive: true
	capReq := httptest.NewRequest(http.MethodGet, "/captive-api", nil)
	capReq.Host = "192.168.1.1:8085"
	capRec := httptest.NewRecorder()
	h.ServeHTTP(capRec, capReq)
	if ct := capRec.Header().Get("Content-Type"); !strings.Contains(ct, "application/captive+json") {
		t.Fatalf("expected application/captive+json, got %q", ct)
	}
	var capJSON map[string]any
	_ = json.NewDecoder(capRec.Body).Decode(&capJSON)
	if capJSON["captive"] != true {
		t.Fatalf("expected captive=true, got %+v", capJSON)
	}

	// 3. Walled Garden CRUD
	wgReq := httptest.NewRequest(http.MethodPost, "/api/walled-garden", strings.NewReader(`{"entry":"1.1.1.1","comment":"DNS"}`))
	wgRec := httptest.NewRecorder()
	h.ServeHTTP(wgRec, wgReq)
	if wgRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/walled-garden = %d (%s)", wgRec.Code, wgRec.Body.String())
	}

	// 4. Profiles & Vouchers generation + CSV export
	pfReq := httptest.NewRequest(http.MethodGet, "/api/profiles", nil)
	pfRec := httptest.NewRecorder()
	h.ServeHTTP(pfRec, pfReq)
	var profs []db.Profile
	_ = json.NewDecoder(pfRec.Body).Decode(&profs)
	if len(profs) < 3 {
		t.Fatalf("expected seeded profiles, got %d", len(profs))
	}

	genBody := `{"profile_id":` + strconv.FormatInt(profs[0].ID, 10) + `,"count":3,"prefix":"GL","batch_label":"TestBatch"}`
	gReq := httptest.NewRequest(http.MethodPost, "/api/vouchers/generate", strings.NewReader(genBody))
	gRec := httptest.NewRecorder()
	h.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/vouchers/generate = %d (%s)", gRec.Code, gRec.Body.String())
	}
	var createdV []db.Voucher
	_ = json.NewDecoder(gRec.Body).Decode(&createdV)
	if len(createdV) != 3 || !strings.HasPrefix(createdV[0].Code, "GL-") {
		t.Fatalf("unexpected vouchers: %+v", createdV)
	}

	csvReq := httptest.NewRequest(http.MethodGet, "/api/vouchers/export.csv", nil)
	csvRec := httptest.NewRecorder()
	h.ServeHTTP(csvRec, csvReq)
	if !strings.Contains(csvRec.Body.String(), createdV[0].Code) {
		t.Fatalf("CSV export missing voucher code %s", createdV[0].Code)
	}

	// 5. ToS enforcement on voucher redeem
	noTos := url.Values{"code": {createdV[0].Code}}
	vReq := httptest.NewRequest(http.MethodPost, "/portal/voucher", strings.NewReader(noTos.Encode()))
	vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vRec := httptest.NewRecorder()
	h.ServeHTTP(vRec, vReq)
	if !strings.Contains(vRec.Header().Get("Location"), "terms+of+service") {
		t.Fatalf("expected ToS rejection redirect, got %q", vRec.Header().Get("Location"))
	}

	// 6. Voucher redeem with ToS accepted
	withTos := url.Values{"code": {createdV[0].Code}, "tos": {"on"}}
	vReq2 := httptest.NewRequest(http.MethodPost, "/portal/voucher", strings.NewReader(withTos.Encode()))
	vReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vReq2.RemoteAddr = "192.168.1.55:12345"
	vRec2 := httptest.NewRecorder()
	h.ServeHTTP(vRec2, vReq2)
	if vRec2.Code != http.StatusSeeOther || !strings.Contains(vRec2.Header().Get("Location"), "/portal/status") {
		t.Fatalf("expected voucher login redirect to /portal/status, got %d -> %q", vRec2.Code, vRec2.Header().Get("Location"))
	}

	// 7. Authenticated OS probes return expected success responses
	pr := httptest.NewRequest(http.MethodGet, "/generate_204", nil)
	pr.RemoteAddr = "192.168.1.55:12346"
	prRec := httptest.NewRecorder()
	h.ServeHTTP(prRec, pr)
	if prRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for authenticated /generate_204, got %d", prRec.Code)
	}

	ap := httptest.NewRequest(http.MethodGet, "/hotspot-detect.html", nil)
	ap.RemoteAddr = "192.168.1.55:12346"
	apRec := httptest.NewRecorder()
	h.ServeHTTP(apRec, ap)
	if !strings.Contains(apRec.Body.String(), "Success") {
		t.Fatalf("expected Apple Success body, got %q", apRec.Body.String())
	}

	// 8. RFC 8908 /captive-api when authenticated -> captive: false
	capReq2 := httptest.NewRequest(http.MethodGet, "/captive-api", nil)
	capReq2.RemoteAddr = "192.168.1.55:12347"
	capRec2 := httptest.NewRecorder()
	h.ServeHTTP(capRec2, capReq2)
	var capJSON2 map[string]any
	_ = json.NewDecoder(capRec2.Body).Decode(&capJSON2)
	if capJSON2["captive"] != false {
		t.Fatalf("expected captive=false when authenticated, got %+v", capJSON2)
	}

	// 9. SharedUsers concurrent login limit enforced
	uBody := `{"username":"shared1","password":"pw1","shared_users":1,"enabled":true}`
	uReq := httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewBufferString(uBody))
	uRec := httptest.NewRecorder()
	h.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/users = %d", uRec.Code)
	}
	lForm := url.Values{"username": {"shared1"}, "password": {"pw1"}, "tos": {"on"}}
	l1 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(lForm.Encode()))
	l1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	l1.RemoteAddr = "192.168.1.60:1111"
	l1Rec := httptest.NewRecorder()
	h.ServeHTTP(l1Rec, l1)
	if !strings.Contains(l1Rec.Header().Get("Location"), "/portal/status") {
		t.Fatalf("first login failed: %q", l1Rec.Header().Get("Location"))
	}
	l2 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(lForm.Encode()))
	l2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	l2.RemoteAddr = "192.168.1.61:2222"
	l2Rec := httptest.NewRecorder()
	h.ServeHTTP(l2Rec, l2)
	if !strings.Contains(l2Rec.Header().Get("Location"), "simultaneous+devices") {
		t.Fatalf("expected shared_users rejection, got %q", l2Rec.Header().Get("Location"))
	}

	// 10. Disconnect active session via API
	sessions, _ := store.ListActiveSessions()
	if len(sessions) == 0 {
		t.Fatalf("expected active sessions")
	}
	dReq := httptest.NewRequest(http.MethodDelete, "/api/sessions/"+strconv.FormatInt(sessions[0].ID, 10), nil)
	dRec := httptest.NewRecorder()
	h.ServeHTTP(dRec, dReq)
	if dRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/sessions = %d (%s)", dRec.Code, dRec.Body.String())
	}

	// 11. Zones CRUD
	zReq := httptest.NewRequest(http.MethodPost, "/api/zones", strings.NewReader(`{"name":"GuestVLAN","ifaces":"br-guest","mode":"captive_portal"}`))
	zRec := httptest.NewRecorder()
	h.ServeHTTP(zRec, zReq)
	if zRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/zones = %d (%s)", zRec.Code, zRec.Body.String())
	}

	// 12. quota_only mode blocks portal POSTs
	srv.Mode = "quota_only"
	qReq := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(lForm.Encode()))
	qReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	qRec := httptest.NewRecorder()
	h.ServeHTTP(qRec, qReq)
	if qRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /portal/login in quota_only mode, got %d", qRec.Code)
	}
}

func TestBootstrapLiveAndAuthSingleflight(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "boot.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	_ = store.CreateUser(&db.User{Username: "alice", Password: "secret-password", Enabled: true})

	srv := NewServer(store, []string{"br-lan"}, "test-secret", t.TempDir())
	srv.Mode = "hybrid"
	const tok = "abcdef0123456789abcdef0123456789"
	var authCalls int32
	srv.AuthSessionFn = func(token string) bool {
		atomic.AddInt32(&authCalls, 1)
		time.Sleep(40 * time.Millisecond)
		return token == tok
	}
	h := srv.Routes()

	// Unauthenticated /api/bootstrap and /api/live must return 401
	for _, ep := range []string{"/api/bootstrap", "/api/live"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s = %d, want 401", ep, rec.Code)
		}
	}

	// 12 concurrent authenticated calls with the same token must deduplicate to 1 auth lookup
	var wg sync.WaitGroup
	errs := make(chan string, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ep := "/api/live"
			if idx == 0 {
				ep = "/api/bootstrap"
			}
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.Header.Set("X-LuCI-Session", tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errs <- ep + " status " + strconv.Itoa(rec.Code)
				return
			}
			if strings.Contains(rec.Body.String(), "secret-password") {
				errs <- ep + " leaked password"
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	if got := atomic.LoadInt32(&authCalls); got != 1 {
		t.Fatalf("expected singleflight AuthSessionFn calls=1, got %d", got)
	}

	// Verify /api/bootstrap returns all expected top-level keys
	bReq := httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil)
	bReq.Header.Set("X-LuCI-Session", tok)
	bRec := httptest.NewRecorder()
	h.ServeHTTP(bRec, bReq)
	var boot map[string]any
	if err := json.Unmarshal(bRec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("decode /api/bootstrap: %v", err)
	}
	for _, k := range []string{"users", "guest", "sessions", "wizard", "interfaces", "certs", "time", "theme", "config", "global", "devices", "portal_settings", "walled_garden", "profiles", "vouchers", "zones", "health"} {
		if _, ok := boot[k]; !ok {
			t.Fatalf("/api/bootstrap missing key %q", k)
		}
	}

	// Verify /api/live stays focused on dynamic state
	lReq := httptest.NewRequest(http.MethodGet, "/api/live", nil)
	lReq.Header.Set("X-LuCI-Session", tok)
	lRec := httptest.NewRecorder()
	h.ServeHTTP(lRec, lReq)
	var live map[string]any
	if err := json.Unmarshal(lRec.Body.Bytes(), &live); err != nil {
		t.Fatalf("decode /api/live: %v", err)
	}
	for _, k := range []string{"users", "sessions", "devices", "global", "health"} {
		if _, ok := live[k]; !ok {
			t.Fatalf("/api/live missing key %q", k)
		}
	}
	if _, hasWizard := live["wizard"]; hasWizard {
		t.Fatalf("/api/live must not include heavy static wizard payload")
	}
}

func TestExternalRADIUSLoginAndEnforcement(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "rad.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "test-secret", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.DisableAuth = true
	ob, _ := radius.NewAccountingOutbox(store.Dir(), 16)
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error { return nil })
	t.Cleanup(func() { _, _, _ = ob.ProcessDue(radius.ClientConfig{}, 8) })
	srv.Outbox = ob
	srv.RadiusClientFn = func(cfg radius.ClientConfig, username, password, ip, mac string) (radius.AuthReply, error) {
		if username == "mysql_user" && password == "secret123" {
			return radius.AuthReply{
				Accepted:          true,
				DownloadKbps:      8000,
				UploadKbps:        2000,
				TrafficLimitBytes: 5 * 1024 * 1024 * 1024,
				SessionTimeoutSec: 3600,
				IdleTimeoutSec:    600,
				FilterID:          "wg0",
			}, nil
		}
		return radius.AuthReply{Accepted: false, ReplyMessage: "SQL auth denied"}, nil
	}
	h := srv.Routes()

	// Rejected login displays Reply-Message without creating any local user
	badForm := url.Values{"username": {"mysql_user"}, "password": {"wrong"}, "tos": {"on"}}
	bReq := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(badForm.Encode()))
	bReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bReq.RemoteAddr = "192.168.1.77:1234"
	bRec := httptest.NewRecorder()
	h.ServeHTTP(bRec, bReq)
	if !strings.Contains(bRec.Header().Get("Location"), "SQL+auth+denied") {
		t.Fatalf("expected Reply-Message redirect, got %q", bRec.Header().Get("Location"))
	}

	// Accepted login creates remote RADIUS session with 5 GiB limit and zero local user password stored
	okForm := url.Values{"username": {"mysql_user"}, "password": {"secret123"}, "tos": {"on"}}
	oReq := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(okForm.Encode()))
	oReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oReq.RemoteAddr = "192.168.1.77:1235"
	oRec := httptest.NewRecorder()
	h.ServeHTTP(oRec, oReq)
	if oRec.Code != http.StatusSeeOther || !strings.Contains(oRec.Header().Get("Location"), "/portal/status") {
		t.Fatalf("expected /portal/status redirect, got %d %q", oRec.Code, oRec.Header().Get("Location"))
	}

	if _, err := store.GetUserByUsername("mysql_user"); err == nil {
		t.Fatal("external RADIUS user must not be stored in local users.json")
	}
	sess, err := store.GetActiveSessionByClient("192.168.1.77", "")
	if err != nil || sess.AuthSource != "radius" || sess.DownloadKbps != 8000 || sess.TrafficLimitBytes != 5*1024*1024*1024 || sess.OutgoingIface != "wg0" {
		t.Fatalf("unexpected remote RADIUS session: %+v err=%v", sess, err)
	}

	// Reboot/restart restoration must NOT disconnect external RADIUS sessions absent from users.json.
	srv.restoreActiveSessions()
	if after, rErr := store.GetActiveSessionByClient("192.168.1.77", ""); rErr != nil || after == nil || !after.Active {
		t.Fatalf("restoreActiveSessions disconnected external RADIUS session: %+v err=%v", after, rErr)
	}

	// Reply-Message containing URL metacharacters must be query-escaped properly.
	srv.RadiusClientFn = func(cfg radius.ClientConfig, username, password, ip, mac string) (radius.AuthReply, error) {
		return radius.AuthReply{Accepted: false, ReplyMessage: "Denied & quota=100%"}, nil
	}
	qReq := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(badForm.Encode()))
	qReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	qReq.RemoteAddr = "192.168.1.78:1234"
	qRec := httptest.NewRecorder()
	h.ServeHTTP(qRec, qReq)
	if loc := qRec.Header().Get("Location"); !strings.Contains(loc, "Denied+%26+quota%3D100%25") {
		t.Fatalf("expected properly escaped Reply-Message, got %q", loc)
	}
}

func TestHandleRadiusCoAEndpoint(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "coa.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "coa-api-sec", t.TempDir())
	srv.RadiusMode = "external"
	srv.DisableAuth = true
	srv.RadiusCoAListen = "127.0.0.1:0"
	srv.ApplyLimitFn = func(_, _ string, _, _ int) error { return nil }

	_, _ = store.UpsertSessionMeta(db.Session{
		Username:          "coa_u",
		IP:                "192.168.1.90",
		AuthSource:        "radius",
		DownloadKbps:      4000,
		TrafficLimitBytes: 1024 * 1024 * 1024,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	coaSrv, err := srv.StartCoAServer(ctx)
	if err != nil {
		t.Fatalf("StartCoAServer: %v", err)
	}
	defer coaSrv.Close()
	srv.RadiusCoAListen = coaSrv.Addr()
	h := srv.Routes()

	// Missing identifier -> 400
	badReq := httptest.NewRequest(http.MethodPost, "/api/radius/coa", strings.NewReader(`{"download_kbps":8000}`))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing identifier, got %d", badRec.Code)
	}

	// Valid CoA update (including 0 quota clear) -> 200 CoA-ACK
	okReq := httptest.NewRequest(http.MethodPost, "/api/radius/coa", strings.NewReader(`{"username":"coa_u","download_kbps":12000,"upload_kbps":3000,"traffic_limit_mb":2048}`))
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK || !strings.Contains(okRec.Body.String(), "CoA-ACK") {
		t.Fatalf("expected 200 CoA-ACK, got %d %s", okRec.Code, okRec.Body.String())
	}
	updated, err := store.GetActiveSessionByClient("192.168.1.90", "")
	if err != nil || updated.DownloadKbps != 12000 || updated.UploadKbps != 3000 || updated.TrafficLimitBytes != 2048*1024*1024 {
		t.Fatalf("session not updated by /api/radius/coa: %+v err=%v", updated, err)
	}

	// Unknown user -> 404 CoA-NAK
	nakReq := httptest.NewRequest(http.MethodPost, "/api/radius/coa", strings.NewReader(`{"username":"nobody","download_kbps":5000}`))
	nakRec := httptest.NewRecorder()
	h.ServeHTTP(nakRec, nakReq)
	if nakRec.Code != http.StatusNotFound || !strings.Contains(nakRec.Body.String(), "CoA-NAK") {
		t.Fatalf("expected 404 CoA-NAK, got %d %s", nakRec.Code, nakRec.Body.String())
	}
}
