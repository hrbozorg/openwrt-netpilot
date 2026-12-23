package portal

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/devices"
	"netpilot/internal/uci"
)

func TestPatchAndPutPreserveUserFields(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	srv.DisableAuth = true
	h := srv.Routes()

	// Verify CORS preflight allows PATCH
	preReq := httptest.NewRequest(http.MethodOptions, "/api/users/1", nil)
	preRec := httptest.NewRecorder()
	h.ServeHTTP(preRec, preReq)
	if preRec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", preRec.Code)
	}
	if !strings.Contains(preRec.Header().Get("Access-Control-Allow-Methods"), "PATCH") {
		t.Fatalf("CORS Allow-Methods missing PATCH: %q", preRec.Header().Get("Access-Control-Allow-Methods"))
	}

	// Create user
	createBody := `{"username":"ali","password":"secret123","download_kbps":4096,"upload_kbps":2048,"traffic_limit_mb":500,"expire_type":"day","expire_value":7,"enabled":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/users", bytes.NewBufferString(createBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/users status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created db.User
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode created: %v", err)
	}

	// Simulate accrued usage
	_ = store.UpdateSessionTraffic(0, created.Username, 12*1024*1024, 0, 0, 0)
	// PATCH only outgoing_iface and kill_switch
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/users/1", bytes.NewBufferString(`{"outgoing_iface":"wg0","kill_switch":true}`))
	patchRec := httptest.NewRecorder()
	h.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/users/1 status = %d, body = %s", patchRec.Code, patchRec.Body.String())
	}
	var patched db.User
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patched); err != nil {
		t.Fatalf("decode patched: %v", err)
	}
	if patched.OutgoingIface != "wg0" || !patched.KillSwitch {
		t.Fatalf("PATCH failed: got outgoing=%q ks=%v", patched.OutgoingIface, patched.KillSwitch)
	}
	if patched.Password != "" || patched.DownloadKbps != 4096 || patched.ExpiresAt != created.ExpiresAt {
		t.Fatalf("PATCH leaked password or overwrote fields: %+v", patched)
	}
	if stored, _ := store.GetUserByID(1); stored == nil || stored.Password != "secret123" {
		t.Fatalf("PATCH overwrote stored DB password: %+v", stored)
	}

	// PUT with blank password & same expiration policy preserves password and expires_at
	putBody := `{"username":"ali","password":"","download_kbps":8192,"upload_kbps":4096,"traffic_limit_mb":1000,"outgoing_iface":"tun0","kill_switch":false,"expire_type":"day","expire_value":7,"enabled":true}`
	putReq := httptest.NewRequest(http.MethodPut, "/api/users/1", bytes.NewBufferString(putBody))
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/users/1 status = %d, body = %s", putRec.Code, putRec.Body.String())
	}
	var updated db.User
	if err := json.Unmarshal(putRec.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.Password != "" || updated.OutgoingIface != "tun0" || updated.KillSwitch || updated.DownloadKbps != 8192 || updated.ExpiresAt != created.ExpiresAt {
		t.Fatalf("PUT leaked password or failed update: %+v (created exp=%q)", updated, created.ExpiresAt)
	}
	if stored, _ := store.GetUserByID(1); stored == nil || stored.Password != "secret123" {
		t.Fatalf("PUT did not preserve stored DB password: %+v", stored)
	}
}

func TestAdminAPIAuthAndSameHostCORS(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	const validTok = "0123456789abcdef0123456789abcdef"
	srv.AuthSessionFn = func(tok string) bool { return tok == validTok }
	srv.AuthLoginFn = func(user, pass string) (string, bool) {
		if user == "root" && pass == "openwrt-pw" {
			return validTok, true
		}
		return "", false
	}
	h := srv.Routes()

	// 1. Public health check & portal stay accessible without auth
	healthReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("/api/health = %d, want 200", healthRec.Code)
	}

	// 2. Unauthenticated admin calls fail with 401
	unauthReq := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/config = %d, want 401", unauthRec.Code)
	}

	// Zero-session token must also fail
	zeroReq := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	zeroReq.Header.Set("X-LuCI-Session", "00000000000000000000000000000000")
	zeroRec := httptest.NewRecorder()
	h.ServeHTTP(zeroRec, zeroReq)
	if zeroRec.Code != http.StatusUnauthorized {
		t.Fatalf("all-zero session = %d, want 401", zeroRec.Code)
	}

	// 3. OpenWrt root login via /api/auth/login returns session token
	badLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"root","password":"wrong"}`))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badLogin)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d, want 401", badRec.Code)
	}

	goodLogin := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewBufferString(`{"username":"root","password":"openwrt-pw"}`))
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodLogin)
	if goodRec.Code != http.StatusOK || !strings.Contains(goodRec.Body.String(), validTok) {
		t.Fatalf("good login = %d body=%s", goodRec.Code, goodRec.Body.String())
	}

	// 4. Valid X-LuCI-Session & Basic Auth succeed; cross-origin evil Origin is NOT reflected
	authReq := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	authReq.Host = "192.168.1.1:8085"
	authReq.Header.Set("Origin", "https://evil.example")
	authReq.Header.Set("X-LuCI-Session", validTok)
	authRec := httptest.NewRecorder()
	h.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("session auth /api/config = %d, want 200", authRec.Code)
	}
	if got := authRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("evil origin reflected: %q", got)
	}

	// Same host across LuCI port -> API port IS allowed
	sameReq := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	sameReq.Host = "192.168.1.1:8085"
	sameReq.Header.Set("Origin", "http://192.168.1.1:8080")
	sameReq.SetBasicAuth("root", "openwrt-pw")
	sameRec := httptest.NewRecorder()
	h.ServeHTTP(sameRec, sameReq)
	if sameRec.Code != http.StatusOK {
		t.Fatalf("BasicAuth /api/config = %d, want 200", sameRec.Code)
	}
	if got := sameRec.Header().Get("Access-Control-Allow-Origin"); got != "http://192.168.1.1:8080" {
		t.Fatalf("same-host CORS = %q, want http://192.168.1.1:8080", got)
	}
}

func TestGlobalAndDeviceQuotaFlow(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	srv.DisableAuth = true
	srv.Mode = "quota_only"
	h := srv.Routes()

	// 1. Update global policy (hourly, 500 MB, 4096/2048 Kbps)
	glReq := httptest.NewRequest(http.MethodPut, "/api/global", bytes.NewBufferString(`{"enabled":true,"period":"hour","download_kbps":4096,"upload_kbps":2048,"traffic_limit_mb":500}`))
	glRec := httptest.NewRecorder()
	h.ServeHTTP(glRec, glReq)
	if glRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/global status = %d, body = %s", glRec.Code, glRec.Body.String())
	}

	// 2. Add explicit exempt override for a phone with hostname + static IP exemption
	devReq := httptest.NewRequest(http.MethodPost, "/api/devices", bytes.NewBufferString(`{"name":"Test Phone","hostname":"Test-Phone","match_mode":"auto","policy":"exempt"}`))
	devRec := httptest.NewRecorder()
	h.ServeHTTP(devRec, devReq)
	if devRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices status = %d, body = %s", devRec.Code, devRec.Body.String())
	}

	// 3. Reconcile live hosts: Test-Phone reconnects using a randomized MAC + new IP; another host is auto-discovered under global policy
	srv.reconcileDevices([]devices.ObservedHost{
		{IP: "192.168.1.120", MAC: "02:aa:bb:cc:dd:11", Hostname: "Test-Phone", Model: "Apple iPhone (Private MAC)", IsRandomizedMAC: true},
		{IP: "192.168.1.204", MAC: "02:aa:bb:cc:dd:22", Hostname: "client1", Model: "Generic Device"},
	})

	list, err := store.ListDevices()
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 devices, got %d (%+v)", len(list), list)
	}
	var phone, cli db.Device
	for _, d := range list {
		if d.Name == "Test Phone" {
			phone = d
		} else {
			cli = d
		}
	}
	if phone.Policy != "exempt" || phone.IP != "192.168.1.120" || phone.MAC != "02:aa:bb:cc:dd:11" {
		t.Fatalf("exempt phone failed to match randomized MAC/hostname: %+v", phone)
	}
	if cli.Policy != "global" || cli.IP != "192.168.1.204" {
		t.Fatalf("auto-discovered device failed: %+v", cli)
	}

	// 4. Simulate client switching to static IP while preserving accumulated usage + period rollover resetting counter
	cli.BytesUsed = 120 * 1024 * 1024
	cli.TrafficUsedMB = 120
	_ = store.UpdateDevice(&cli)
	srv.reconcileDevices([]devices.ObservedHost{
		{IP: "192.168.1.222", MAC: "02:aa:bb:cc:dd:22", Hostname: "client1", IsStaticIP: true},
	})
	updatedCli, _ := store.GetDeviceByID(cli.ID)
	if updatedCli.IP != "192.168.1.222" || !updatedCli.IsStaticIP || updatedCli.BytesUsed != 120*1024*1024 {
		t.Fatalf("static IP migration did not preserve usage: %+v", updatedCli)
	}

	// Simulate global window expiry -> must reset global device usage to 0
	g, _ := store.GetGlobalConfig()
	g.PeriodResetAt = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	_ = store.UpdateGlobalConfig(g)
	srv.reconcileDevices([]devices.ObservedHost{
		{IP: "192.168.1.222", MAC: "02:aa:bb:cc:dd:22", Hostname: "client1", IsStaticIP: true},
	})
	afterRollover, _ := store.GetDeviceByID(cli.ID)
	if afterRollover.BytesUsed != 0 || afterRollover.TrafficUsedMB != 0 {
		t.Fatalf("expected period rollover to reset global device usage, got %+v", afterRollover)
	}

	// 5. Inline PATCH device to custom policy
	patchReq := httptest.NewRequest(http.MethodPatch, "/api/devices/2", bytes.NewBufferString(`{"policy":"custom","download_kbps":8192,"upload_kbps":4096,"traffic_limit_mb":1000,"period":"weekly"}`))
	patchRec := httptest.NewRecorder()
	h.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/devices/2 status = %d", patchRec.Code)
	}

	// 6. Verify NewServer defaults to quota_only (Mode A) & DUID/DHCP static lease fields persist, and unmanaged hides without duplication
	defSrv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	if defSrv.Mode != "quota_only" {
		t.Fatalf("NewServer default Mode = %q, want quota_only", defSrv.Mode)
	}
	hideReq := httptest.NewRequest(http.MethodPatch, "/api/devices/"+strconv.FormatInt(cli.ID, 10), bytes.NewBufferString(`{"policy":"unmanaged","enabled":true}`))
	hideRec := httptest.NewRecorder()
	h.ServeHTTP(hideRec, hideReq)
	if hideRec.Code != http.StatusOK {
		t.Fatalf("PATCH unmanaged status = %d", hideRec.Code)
	}
	srv.reconcileDevices([]devices.ObservedHost{
		{IP: "192.168.1.222", MAC: "02:aa:bb:cc:dd:22", Hostname: "client1", IsStaticIP: true},
	})
	devsAfterHide, _ := store.ListDevices()
	unmanagedCount := 0
	for _, d := range devsAfterHide {
		if d.MAC == "02:aa:bb:cc:dd:22" {
			if d.Policy != "unmanaged" {
				t.Fatalf("expected unmanaged policy preserved across reconcileDevices, got %+v", d)
			}
			unmanagedCount++
		}
	}
	if unmanagedCount != 1 {
		t.Fatalf("expected exactly 1 unmanaged row for client1, got %d", unmanagedCount)
	}
	duidReq := httptest.NewRequest(http.MethodPost, "/api/devices", bytes.NewBufferString(`{"name":"Phone DUID","duid":"00010001aabbccdd","lease_time":"12h","ipv6_token":"::10","set_tag":"trusted","match_tag":"lan","sync_dhcp":true,"match_mode":"duid","policy":"exempt"}`))
	duidRec := httptest.NewRecorder()
	h.ServeHTTP(duidRec, duidReq)
	if duidRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/devices (DUID) status = %d, body = %s", duidRec.Code, duidRec.Body.String())
	}
	duidDev := db.Device{}
	if err := json.Unmarshal(duidRec.Body.Bytes(), &duidDev); err != nil {
		t.Fatalf("decode DUID device: %v", err)
	}
	if duidDev.DUID != "00010001aabbccdd" || duidDev.LeaseTime != "12h" || duidDev.IPv6Token != "::10" || duidDev.SetTag != "trusted" || !duidDev.SyncDHCP {
		t.Fatalf("DUID/DHCP fields did not persist cleanly: %+v", duidDev)
	}
}

func TestCaptivePortalMultiPageThemeAndFlow(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "portal.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	srv.ThemeDir = filepath.Join(t.TempDir(), "theme")
	srv.Mode = "captive_portal"
	srv.DisableAuth = true
	h := srv.Routes()

	// 1. OpenWrt /luci-static & theme asset endpoints
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/luci-static/bootstrap/cascade.css", "OpenWrt"},
		{"/luci-static/bootstrap/logo.svg", "<svg"},
		{"/portal/theme/portal.css", "np-portal-shell"},
		{"/portal/theme/portal.js", "np_quota_bar"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("GET %s = %d, missing %q", tc.path, rec.Code, tc.want)
		}
	}

	// 2. index, login, status (unauthenticated), register (disabled -> 403), 4xx (404)
	idxRec := httptest.NewRecorder()
	h.ServeHTTP(idxRec, httptest.NewRequest(http.MethodGet, "/portal", nil))
	if idxRec.Code != 200 || !strings.Contains(idxRec.Body.String(), "/luci-static/bootstrap/cascade.css") {
		t.Fatalf("GET /portal = %d", idxRec.Code)
	}

	loginPage := httptest.NewRecorder()
	h.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/portal/login", nil))
	if loginPage.Code != 200 || !strings.Contains(loginPage.Body.String(), "Account Login") {
		t.Fatalf("GET /portal/login = %d", loginPage.Code)
	}

	unauthStatus := httptest.NewRecorder()
	h.ServeHTTP(unauthStatus, httptest.NewRequest(http.MethodGet, "/portal/status", nil))
	if unauthStatus.Code != 200 || !strings.Contains(unauthStatus.Body.String(), "Not Connected") {
		t.Fatalf("GET /portal/status unauth = %d", unauthStatus.Code)
	}

	notFoundRec := httptest.NewRecorder()
	h.ServeHTTP(notFoundRec, httptest.NewRequest(http.MethodGet, "/portal/does-not-exist", nil))
	if notFoundRec.Code != http.StatusNotFound || !strings.Contains(notFoundRec.Body.String(), "Error 404") {
		t.Fatalf("GET /portal/does-not-exist = %d (%s)", notFoundRec.Code, notFoundRec.Body.String())
	}

	// Register disabled -> 403 4xx.html
	regForm := url.Values{"username": {"newuser"}, "password": {"pass1234"}, "confirm_password": {"pass1234"}}
	regReq := httptest.NewRequest(http.MethodPost, "/portal/register", strings.NewReader(regForm.Encode()))
	regReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	regReq.RemoteAddr = "192.168.1.55:12345"
	regRec := httptest.NewRecorder()
	h.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusForbidden || !strings.Contains(regRec.Body.String(), "403") {
		t.Fatalf("POST /portal/register disabled = %d", regRec.Code)
	}

	// 3a. Enable allow_register with default RequireApproval=true -> register holds user in PendingApproval until OpenWrt admin approves
	g, _ := store.GetGuestConfig()
	if !g.RequireApproval {
		t.Fatalf("expected default guest RequireApproval=true")
	}
	g.AllowRegister = true
	_ = store.UpdateGuestConfig(g)

	pendForm := url.Values{"username": {"penduser"}, "password": {"pass1234"}, "confirm_password": {"pass1234"}}
	pendReq := httptest.NewRequest(http.MethodPost, "/portal/register", strings.NewReader(pendForm.Encode()))
	pendReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pendReq.RemoteAddr = "192.168.1.54:12345"
	pendRec := httptest.NewRecorder()
	h.ServeHTTP(pendRec, pendReq)
	if pendRec.Code != http.StatusSeeOther || !strings.Contains(pendRec.Header().Get("Location"), "/portal/register?ok=") {
		t.Fatalf("POST /portal/register pending = %d loc=%q", pendRec.Code, pendRec.Header().Get("Location"))
	}
	pu, err := store.GetUserByUsername("penduser")
	if err != nil || !pu.PendingApproval || pu.Enabled {
		t.Fatalf("expected penduser pending=true enabled=false, got err=%v user=%+v", err, pu)
	}
	// Login must be blocked while pending approval
	pendLoginReq := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(pendForm.Encode()))
	pendLoginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pendLoginReq.RemoteAddr = "192.168.1.54:12346"
	pendLoginRec := httptest.NewRecorder()
	h.ServeHTTP(pendLoginRec, pendLoginReq)
	if pendLoginRec.Code != http.StatusSeeOther || !strings.Contains(pendLoginRec.Header().Get("Location"), "pending+administrator+approval") {
		t.Fatalf("POST /portal/login while pending = %d loc=%q", pendLoginRec.Code, pendLoginRec.Header().Get("Location"))
	}
	// Admin approves via POST /api/users/{id}/approve
	appReq := httptest.NewRequest(http.MethodPost, "/api/users/"+strconv.FormatInt(pu.ID, 10)+"/approve", strings.NewReader("{}"))
	appRec := httptest.NewRecorder()
	h.ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("POST approve status = %d body=%s", appRec.Code, appRec.Body.String())
	}
	var approved db.User
	_ = json.NewDecoder(appRec.Body).Decode(&approved)
	if approved.PendingApproval || !approved.Enabled {
		t.Fatalf("expected approved user pending=false enabled=true, got %+v", approved)
	}
	// Approved user can now log in via /portal/login
	pendLoginRec2 := httptest.NewRecorder()
	pendLoginReq2 := httptest.NewRequest(http.MethodPost, "/portal/login", strings.NewReader(pendForm.Encode()))
	pendLoginReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pendLoginReq2.RemoteAddr = "192.168.1.54:12347"
	h.ServeHTTP(pendLoginRec2, pendLoginReq2)
	if pendLoginRec2.Code != http.StatusSeeOther || !strings.Contains(pendLoginRec2.Header().Get("Location"), "/portal/status") {
		t.Fatalf("POST /portal/login after approve = %d loc=%q", pendLoginRec2.Code, pendLoginRec2.Header().Get("Location"))
	}

	// 3b. Disable RequireApproval -> POST /portal/register creates active account immediately
	g.RequireApproval = false
	_ = store.UpdateGuestConfig(g)

	regReq2 := httptest.NewRequest(http.MethodPost, "/portal/register", strings.NewReader(regForm.Encode()))
	regReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	regReq2.RemoteAddr = "192.168.1.55:12346"
	regRec2 := httptest.NewRecorder()
	h.ServeHTTP(regRec2, regReq2)
	if regRec2.Code != http.StatusSeeOther || !strings.Contains(regRec2.Header().Get("Location"), "/portal/status") {
		t.Fatalf("POST /portal/register enabled = %d loc=%q", regRec2.Code, regRec2.Header().Get("Location"))
	}

	stReq := httptest.NewRequest(http.MethodGet, "/portal/status", nil)
	stReq.RemoteAddr = "192.168.1.55:12347"
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, stReq)
	if stRec.Code != 200 || !strings.Contains(stRec.Body.String(), "newuser") || !strings.Contains(stRec.Body.String(), "Logout") {
		t.Fatalf("GET /portal/status auth = %d body=%s", stRec.Code, stRec.Body.String())
	}

	outReq := httptest.NewRequest(http.MethodPost, "/portal/logout", nil)
	outReq.RemoteAddr = "192.168.1.55:12348"
	outRec := httptest.NewRecorder()
	h.ServeHTTP(outRec, outReq)
	if outRec.Code != http.StatusSeeOther || !strings.Contains(outRec.Header().Get("Location"), "/portal?ok=Disconnected") {
		t.Fatalf("POST /portal/logout = %d loc=%q", outRec.Code, outRec.Header().Get("Location"))
	}

	// 4. Verify template.zip contains all 6 HTML pages + portal.css + portal.js
	zipRec := httptest.NewRecorder()
	h.ServeHTTP(zipRec, httptest.NewRequest(http.MethodGet, "/api/theme/template.zip", nil))
	if zipRec.Code != 200 {
		t.Fatalf("template.zip status = %d", zipRec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
	if err != nil {
		t.Fatalf("invalid template.zip: %v", err)
	}
	found := map[string]bool{}
	for _, f := range zr.File {
		found[f.Name] = true
	}
	for _, need := range []string{"index.html", "login.html", "status.html", "register.html", "4xx.html", "5xx.html", "portal.css", "portal.js"} {
		if !found[need] {
			t.Fatalf("template.zip missing %s (got %+v)", need, found)
		}
	}
}

func TestThemeZipSlipAndGuestPartialUpdateAndDevicePut(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.ThemeDir = t.TempDir()
	srv.DisableAuth = true
	h := srv.Routes()

	// 1. Zip Slip upload attempt must fail with 400
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	w, _ := zw.Create("index.html")
	_, _ = w.Write([]byte("<html>ok</html>"))
	w2, _ := zw.Create("../../evil.txt")
	_, _ = w2.Write([]byte("pwn"))
	_ = zw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "/api/theme/upload", bytes.NewReader(zbuf.Bytes()))
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for zip slip attempt, got %d (%s)", upRec.Code, upRec.Body.String())
	}

	// 2. Partial PUT /api/guest omitting require_approval preserves existing true value
	partReq := httptest.NewRequest(http.MethodPut, "/api/guest", strings.NewReader(`{"allow_register":true,"download_kbps":1024}`))
	partRec := httptest.NewRecorder()
	h.ServeHTTP(partRec, partReq)
	if partRec.Code != http.StatusOK {
		t.Fatalf("partial PUT /api/guest = %d (%s)", partRec.Code, partRec.Body.String())
	}
	g, _ := store.GetGuestConfig()
	if !g.RequireApproval || !g.AllowRegister {
		t.Fatalf("expected RequireApproval=true and AllowRegister=true preserved, got %+v", g)
	}

	// 3. PUT /api/devices/{id} changing period updates PeriodResetAt
	dev := &db.Device{Name: "TestDev", MAC: "aa:bb:cc:dd:ee:01", Policy: "custom", Period: "day", PeriodResetAt: "2020-01-01T00:00:00Z", Enabled: true}
	if err := store.CreateDevice(dev); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	putDev := httptest.NewRequest(http.MethodPut, "/api/devices/"+strconv.FormatInt(dev.ID, 10), strings.NewReader(`{"name":"TestDev","policy":"custom","period":"hour","download_kbps":512,"upload_kbps":256,"enabled":true}`))
	putDevRec := httptest.NewRecorder()
	h.ServeHTTP(putDevRec, putDev)
	if putDevRec.Code != http.StatusOK {
		t.Fatalf("PUT /api/devices = %d (%s)", putDevRec.Code, putDevRec.Body.String())
	}
	var updated db.Device
	_ = json.NewDecoder(putDevRec.Body).Decode(&updated)
	if updated.Period != "hour" || updated.PeriodResetAt == "" || updated.PeriodResetAt == "2020-01-01T00:00:00Z" {
		t.Fatalf("expected updated hour PeriodResetAt, got %+v", updated)
	}
}

func TestPortalUsesOpenWrtHostnameAndDescription(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "sysinfo.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "netpilot-secret", t.TempDir())
	srv.Mode = "captive_portal"
	srv.DisableAuth = true
	srv.ListenPort = "9090"
	srv.TLSListenPort = "9443"
	srv.SystemInfoFn = func() uci.SystemInfo {
		return uci.SystemInfo{Hostname: "GameLand", Description: "Cafe Game WiFi"}
	}
	h := srv.Routes()

	for _, path := range []string{"/portal", "/portal/login", "/portal/status", "/portal/register", "/portal/nope"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if !strings.Contains(body, "GameLand") || !strings.Contains(body, "Cafe Game WiFi") {
			t.Fatalf("%s missing OpenWrt hostname/description: %s", path, body)
		}
		if strings.Contains(body, "NetPilot Portal") || strings.Contains(body, "NetPilot Login") || strings.Contains(body, "NetPilot Status") || strings.Contains(body, "NetPilot Register") {
			t.Fatalf("%s still contains generic NetPilot title", path)
		}
	}

	// Verify /api/health reports configured ports
	hReq := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	hRec := httptest.NewRecorder()
	h.ServeHTTP(hRec, hReq)
	var health map[string]any
	_ = json.NewDecoder(hRec.Body).Decode(&health)
	if health["listen_port"] != "9090" || health["tls_listen_port"] != "9443" {
		t.Fatalf("unexpected /api/health ports: %+v", health)
	}

	// Verify invalid listen port is rejected by PUT /api/config
	badReq := httptest.NewRequest(http.MethodPut, "/api/config", strings.NewReader(`{"listen":":99999"}`))
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid listen port, got %d (%s)", badRec.Code, badRec.Body.String())
	}
}
