package portal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpilot/internal/cal"
	"netpilot/internal/certs"
	"netpilot/internal/db"
	"netpilot/internal/devices"
	"netpilot/internal/pbr"
	"netpilot/internal/radius"
	"netpilot/internal/tc"
	"netpilot/internal/uci"
)

type Server struct {
	Store                *db.Store
	Certs                *certs.Manager
	ThemeDir             string
	Mode                 string
	mu                   sync.RWMutex
	enforceMu            sync.Mutex
	cleanupMu            sync.RWMutex
	enforcerCancel       context.CancelFunc
	enforcerWG           sync.WaitGroup
	disabled             bool
	restoredOnce         sync.Once
	wgTickCount          int
	acctTickCount        int
	verifyTickCount      int
	Ifaces               []string
	RadiusMode           string // off, managed, external
	RadiusServer         string
	RadiusAcctServer     string
	RadiusAuthPort       int
	RadiusAcctPort       int
	RadiusCoAListen      string
	RadiusCoAClients     string
	RadiusNASID          string
	RadiusNASIP          string
	RadiusSecret         string
	RadiusRequireMsgAuth bool
	RadiusAcctOnOff      bool
	Outbox               *radius.AccountingOutbox
	DefaultOutgoing      string
	DefaultKillSwitch    bool
	ListenPort           string
	TLSListenPort        string
	OnCertReady          func()
	DisableAuth          bool
	AuthSessionFn        func(token string) bool
	AuthLoginFn          func(username, password string) (string, bool)
	RadiusClientFn       func(cfg radius.ClientConfig, username, password, ip, mac string) (radius.AuthReply, error)
	RadiusChallengeFn    func(cfg radius.ClientConfig, username, password, ip, mac string, state []byte) (radius.AuthReply, error)
	ApplyLimitFn         func(iface, ip string, downKbps, upKbps int) error
	SystemInfoFn         func() uci.SystemInfo
	authCache            authCache
	loginLimiter         loginLimiter
	challenges           challengeStore
	events               eventLog
	outboxLifeMu         sync.Mutex
	deferredFlushMu      sync.Mutex
	outboxIdle           *sync.Cond
	outboxActive         int
	outboxDraining       bool
	outboxInitErr        string
	deferredAcct         []radius.AccountingEvent
	deferredDropped      int64
	acctOffEventID       string
	deferredEnqueueFn    func(*radius.AccountingOutbox, radius.AccountingEvent) (bool, error)
}

func NewServer(store *db.Store, ifaces []string, secret, certDir string) *Server {
	if len(ifaces) == 0 {
		ifaces = []string{"br-lan"}
	}
	return &Server{
		Store:                store,
		Certs:                certs.NewManager(certDir),
		ThemeDir:             defaultThemeDir,
		Mode:                 "quota_only",
		Ifaces:               ifaces,
		RadiusMode:           "off",
		RadiusServer:         "127.0.0.1",
		RadiusAuthPort:       1812,
		RadiusAcctPort:       1813,
		RadiusCoAListen:      "127.0.0.1:3799",
		RadiusNASID:          "netpilot",
		RadiusSecret:         secret,
		RadiusRequireMsgAuth: true,
		ListenPort:           "8085",
		TLSListenPort:        "8443",
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// OpenWrt LuCI native CSS/favicon/js assets & Captive portal pages / RFC 8908 API
	mux.HandleFunc("/luci-static/", s.handleLuciStatic)
	mux.HandleFunc("/captive-api", s.handleCaptiveAPI)
	mux.HandleFunc("/generate_204", s.handleCaptiveProbe)
	mux.HandleFunc("/gen_204", s.handleCaptiveProbe)
	mux.HandleFunc("/hotspot-detect.html", s.handleCaptiveProbe)
	mux.HandleFunc("/library/test/success.html", s.handleCaptiveProbe)
	mux.HandleFunc("/connecttest.txt", s.handleCaptiveProbe)
	mux.HandleFunc("/ncsi.txt", s.handleCaptiveProbe)
	mux.HandleFunc("/redirect", s.handleCaptiveProbe)
	mux.HandleFunc("/fwlink", s.handleCaptiveProbe)
	mux.HandleFunc("/success.txt", s.handleCaptiveProbe)
	mux.HandleFunc("/canonical.html", s.handleCaptiveProbe)
	mux.HandleFunc("/check_network_status.txt", s.handleCaptiveProbe)
	mux.HandleFunc("/portal", s.handlePortalPage)
	mux.HandleFunc("/portal/login", s.handlePortalLogin)
	mux.HandleFunc("/portal/guest", s.handleGuestLogin)
	mux.HandleFunc("/portal/voucher", s.handlePortalVoucher)
	mux.HandleFunc("/portal/status", s.handlePortalStatus)
	mux.HandleFunc("/portal/logout", s.handlePortalLogout)
	mux.HandleFunc("/portal/register", s.handlePortalRegister)
	mux.HandleFunc("/portal/theme/", s.handleThemeAsset)
	mux.HandleFunc("/portal/", func(w http.ResponseWriter, r *http.Request) {
		s.renderPortalError(w, http.StatusNotFound, "Requested portal page was not found.")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "API endpoint not found"})
			return
		}
		setNoCacheProbeHeaders(w)
		http.Redirect(w, r, s.portalRedirectURL(r), http.StatusFound)
	})

	// Management API (requires OpenWrt LuCI ubus session or root credentials)
	mux.HandleFunc("/api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("/api/bootstrap", s.requireAdmin(s.handleBootstrap))
	mux.HandleFunc("/api/live", s.requireAdmin(s.handleLive))
	mux.HandleFunc("/api/theme", s.requireAdmin(s.handleThemeStatus))
	mux.HandleFunc("/api/theme/template.zip", s.requireAdmin(s.handleThemeTemplateZip))
	mux.HandleFunc("/api/theme/upload", s.requireAdmin(s.handleThemeUpload))
	mux.HandleFunc("/api/portal-settings", s.requireAdmin(s.handlePortalSettings))
	mux.HandleFunc("/api/walled-garden", s.requireAdmin(s.handleWalledGarden))
	mux.HandleFunc("/api/walled-garden/", s.requireAdmin(s.handleWalledGardenByID))
	mux.HandleFunc("/api/profiles", s.requireAdmin(s.handleProfiles))
	mux.HandleFunc("/api/profiles/", s.requireAdmin(s.handleProfileByID))
	mux.HandleFunc("/api/vouchers", s.requireAdmin(s.handleVouchers))
	mux.HandleFunc("/api/vouchers/generate", s.requireAdmin(s.handleVouchersGenerate))
	mux.HandleFunc("/api/vouchers/export.csv", s.requireAdmin(s.handleVouchersExportCSV))
	mux.HandleFunc("/api/vouchers/", s.requireAdmin(s.handleVoucherByID))
	mux.HandleFunc("/api/zones", s.requireAdmin(s.handleZones))
	mux.HandleFunc("/api/zones/", s.requireAdmin(s.handleZoneByID))
	mux.HandleFunc("/api/users", s.requireAdmin(s.handleUsers))
	mux.HandleFunc("/api/users/", s.requireAdmin(s.handleUserByID))
	mux.HandleFunc("/api/global", s.requireAdmin(s.handleGlobalConfig))
	mux.HandleFunc("/api/global/reset", s.requireAdmin(s.handleGlobalReset))
	mux.HandleFunc("/api/devices", s.requireAdmin(s.handleDevices))
	mux.HandleFunc("/api/devices/", s.requireAdmin(s.handleDeviceByID))
	mux.HandleFunc("/api/guest", s.requireAdmin(s.handleGuestConfig))
	mux.HandleFunc("/api/sessions", s.requireAdmin(s.handleSessions))
	mux.HandleFunc("/api/sessions/", s.requireAdmin(s.handleSessionByID))
	mux.HandleFunc("/api/radius/disconnect", s.requireAdmin(s.handleRadiusDisconnect))
	mux.HandleFunc("/api/radius/test", s.requireAdmin(s.handleRadiusTest))
	mux.HandleFunc("/api/radius/coa", s.requireAdmin(s.handleRadiusCoA))
	mux.HandleFunc("/api/radius/outbox", s.requireAdmin(s.handleRadiusOutbox))
	mux.HandleFunc("/api/backup", s.requireAdmin(s.handleBackup))
	mux.HandleFunc("/api/restore", s.requireAdmin(s.handleRestore))
	mux.HandleFunc("/api/events", s.requireAdmin(s.handleEvents))
	mux.HandleFunc("/api/wizard", s.requireAdmin(s.handleWizard))
	mux.HandleFunc("/api/interfaces", s.requireAdmin(s.handleInterfaces))
	mux.HandleFunc("/api/certs", s.requireAdmin(s.handleCerts))
	mux.HandleFunc("/api/certs/acme", s.requireAdmin(s.handleCertsACME))
	mux.HandleFunc("/api/config", s.requireAdmin(s.handleConfig))
	mux.HandleFunc("/api/time", s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, cal.FormatAll(time.Now()))
	}))
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		httpPort := s.ListenPort
		tlsPort := s.TLSListenPort
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":          "ok",
			"listen_port":     httpPort,
			"tls_listen_port": tlsPort,
			"tls_ready":       s.Certs.Status().Present,
		})
	})

	return withCORS(mux)
}

func (s *Server) getSystemInfo() uci.SystemInfo {
	var info uci.SystemInfo
	if s.SystemInfoFn != nil {
		info = s.SystemInfoFn()
	} else {
		info = uci.LoadSystemInfo()
	}
	info.Hostname = strings.TrimSpace(info.Hostname)
	info.Description = strings.TrimSpace(info.Description)
	if info.Hostname == "" {
		info.Hostname = "NetPilot"
	}
	return info
}

func (s *Server) buildPortalTemplateData(r *http.Request) map[string]any {
	g, _ := s.Store.GetGuestConfig()
	sys := s.getSystemInfo()
	ps := s.getPortalSettings()
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	guestEnabled := g != nil && g.Enabled && mode != "quota_only"
	registerEnabled := g != nil && g.AllowRegister && mode != "quota_only"

	ip := clientIP(r)
	mac := lookupMAC(ip)
	logoURL := ps.BrandLogoURL
	if logoURL == "" {
		logoURL = "/luci-static/bootstrap/logo.svg"
	}
	data := map[string]any{
		"Hostname":        sys.Hostname,
		"Description":     sys.Description,
		"Lang":            ps.Lang,
		"Dir":             ps.Dir,
		"BrandColor":      ps.BrandColor,
		"BrandLogoURL":    logoURL,
		"WelcomeText":     ps.WelcomeText,
		"TOSEnabled":      ps.TOSEnabled,
		"TOSText":         ps.TOSText,
		"NextURL":         safeRedirectURL(r.URL.Query().Get("next")),
		"VoucherEnabled":  mode != "quota_only",
		"GuestEnabled":    guestEnabled,
		"RegisterEnabled": registerEnabled,
		"RequireApproval": g != nil && g.RequireApproval,
		"ClientIP":        ip,
		"ClientMAC":       mac,
		"Authenticated":   false,
		"Error":           r.URL.Query().Get("err"),
		"Success":         r.URL.Query().Get("ok"),
	}
	sess, err := s.Store.GetActiveSessionByClient(ip, mac)
	if (err != nil || sess == nil) && mode != "quota_only" {
		if s.tryAutoMACCookie(ip, mac) {
			sess, err = s.Store.GetActiveSessionByClient(ip, mac)
		}
	}
	if err == nil && sess != nil {
		data["Authenticated"] = true
		data["Username"] = sess.Username
		if t, pErr := time.Parse(time.RFC3339, sess.StartedAt); pErr == nil {
			data["StartedAt"] = t.In(time.Local).Format("2006-01-02 15:04:05")
		} else {
			data["StartedAt"] = sess.StartedAt
		}
		if sess.MAC != "" {
			data["ClientMAC"] = sess.MAC
		}
		if u, uErr := s.Store.GetUserByUsername(sess.Username); uErr == nil {
			data["IsGuest"] = u.IsGuest
			data["DownloadKbps"] = u.DownloadKbps
			data["UploadKbps"] = u.UploadKbps
			data["TrafficLimitMB"] = u.TrafficLimitMB
			data["TrafficUsedMB"] = u.TrafficUsedMB
			data["OutgoingIface"] = u.OutgoingIface
			if u.ExpiresAt != "" {
				if t, pErr := time.Parse(time.RFC3339, u.ExpiresAt); pErr == nil {
					data["ExpiresAt"] = t.In(time.Local).Format("2006-01-02 15:04")
				} else {
					data["ExpiresAt"] = u.ExpiresAt
				}
			}
		}
	}
	return data
}

func (s *Server) handlePortalPage(w http.ResponseWriter, r *http.Request) {
	s.renderPortalPage(w, http.StatusOK, "index.html", s.buildPortalTemplateData(r))
}

func (s *Server) handlePortalStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.renderPortalError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	s.renderPortalPage(w, http.StatusOK, "status.html", s.buildPortalTemplateData(r))
}

func (s *Server) handlePortalLogout(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	mac := lookupMAC(ip)
	macLow := strings.ToLower(strings.TrimSpace(mac))
	if sessions, err := s.Store.ListActiveSessions(); err == nil {
		for i := range sessions {
			ss := &sessions[i]
			if (ip != "" && ss.IP == ip) || (macLow != "" && strings.ToLower(ss.MAC) == macLow) {
				if mac == "" {
					mac = ss.MAC
					macLow = strings.ToLower(strings.TrimSpace(mac))
				}
				s.disconnectSessionWithCause(ss, true, radius.CauseUserRequest)
			}
		}
	} else {
		_ = s.Store.DeactivateClientSessions(ip, mac)
	}
	_ = s.Store.DeleteMACCookie(mac)
	pbr.RemoveClientRoute(ip)
	s.removeLimitAll(ip)
	tc.RemoveAllowedMAC(mac)
	http.Redirect(w, r, "/portal?ok=Disconnected", http.StatusSeeOther)
}

func (s *Server) handlePortalRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.renderPortalPage(w, http.StatusOK, "register.html", s.buildPortalTemplateData(r))
		return
	}
	if r.Method != http.MethodPost {
		s.renderPortalError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	s.mu.RLock()
	curMode := s.Mode
	s.mu.RUnlock()
	if curMode == "quota_only" {
		s.renderPortalError(w, http.StatusForbidden, "Self-registration is disabled in quota-only mode.")
		return
	}
	g, err := s.Store.GetGuestConfig()
	if err != nil || !g.AllowRegister {
		s.renderPortalError(w, http.StatusForbidden, "Self-registration is currently disabled.")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	confirm := r.FormValue("confirm_password")
	if len(username) < 3 || len(username) > 32 || strings.ContainsAny(username, " \t\r\n") {
		http.Redirect(w, r, "/portal/register?err=Invalid+username+(3-32+chars,+no+spaces)", http.StatusSeeOther)
		return
	}
	if len(password) < 4 || (confirm != "" && password != confirm) {
		http.Redirect(w, r, "/portal/register?err=Password+mismatch+or+too+short", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	mac := lookupMAC(ip)
	u := &db.User{
		Username:        username,
		Password:        password,
		IP:              ip,
		UploadKbps:      g.UploadKbps,
		DownloadKbps:    g.DownloadKbps,
		TrafficLimitMB:  g.TrafficLimitMB,
		ExpireType:      g.ExpireType,
		ExpireValue:     g.ExpireValue,
		OutgoingIface:   g.OutgoingIface,
		KillSwitch:      g.KillSwitch,
		Enabled:         !g.RequireApproval,
		PendingApproval: g.RequireApproval,
	}
	if err := s.Store.CreateUser(u); err != nil {
		http.Redirect(w, r, "/portal/register?err=Username+already+exists", http.StatusSeeOther)
		return
	}
	if g.RequireApproval {
		http.Redirect(w, r, "/portal/register?ok=Registration+submitted.+Waiting+for+OpenWrt+admin+approval.", http.StatusSeeOther)
		return
	}
	s.syncRadius()
	_ = s.Store.UpsertSession(u.Username, mac, ip)
	_ = tc.AllowClient(mac, ip)
	s.applyLimitAll(ip, u.DownloadKbps, u.UploadKbps)
	outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
	if err := pbr.ApplyClientRoute(ip, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: register pbr (%s -> %s): %v", ip, outIf, err)
	}
	http.Redirect(w, r, "/portal/status?ok=Account+created+and+connected", http.StatusSeeOther)
}

func (s *Server) handlePortalLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if tok := strings.TrimSpace(r.URL.Query().Get("challenge")); tok != "" {
			if ch, ok := s.challenges.get(tok); ok && ch.ip == clientIP(r) {
				renderChallengePage(w, tok, ch.prompt, r.URL.Query().Get("err"))
				return
			}
			http.Redirect(w, r, "/portal/login?err=Verification+session+expired", http.StatusSeeOther)
			return
		}
		s.renderPortalPage(w, http.StatusOK, "login.html", s.buildPortalTemplateData(r))
		return
	}
	if r.Method != http.MethodPost {
		s.renderPortalError(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return
	}
	s.mu.RLock()
	curMode := s.Mode
	s.mu.RUnlock()
	if curMode == "quota_only" {
		s.renderPortalError(w, http.StatusForbidden, "Captive portal login is disabled in quota-only mode.")
		return
	}
	ip := clientIP(r)
	if allowed, retry := s.loginLimiter.allow(ip); !allowed {
		s.recordEvent("warn", "auth", fmt.Sprintf("Rate-limited portal login ip=%s", ip))
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		http.Redirect(w, r, "/portal/login?err=Too+many+failed+attempts.+Please+wait+and+retry.", http.StatusSeeOther)
		return
	}
	ps := s.getPortalSettings()
	mac := lookupMAC(ip)

	// Step 2 of RFC 2865 Access-Challenge / 2FA (OTP)
	if chTok := strings.TrimSpace(r.FormValue("challenge_token")); chTok != "" {
		ch, ok := s.challenges.take(chTok)
		if !ok || ch.ip != ip {
			http.Redirect(w, r, "/portal/login?err=Verification+session+expired", http.StatusSeeOther)
			return
		}
		otp := r.FormValue("otp")
		rep, rErr := s.authenticateRADIUSState(ch.username, otp, ip, ch.mac, ch.state)
		if rErr != nil {
			log.Printf("netpilot radius challenge (%s): %v", ch.username, rErr)
			http.Redirect(w, r, "/portal/login?err=RADIUS+server+unreachable", http.StatusSeeOther)
			return
		}
		if rep.Challenge {
			newTok, pErr := s.challenges.put(radiusChallenge{
				username: ch.username,
				state:    rep.State,
				ip:       ip,
				mac:      ch.mac,
				prompt:   rep.ReplyMessage,
				redirect: ch.redirect,
			})
			if pErr == nil {
				http.Redirect(w, r, "/portal/login?challenge="+newTok, http.StatusSeeOther)
				return
			}
		}
		if !rep.Accepted {
			s.loginLimiter.recordFail(ip)
			s.recordEvent("warn", "radius", fmt.Sprintf("RADIUS login rejected user=%s ip=%s", ch.username, ip))
			msg := rep.ReplyMessage
			if msg == "" {
				msg = "Invalid verification code"
			}
			http.Redirect(w, r, "/portal/login?err="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
		s.loginLimiter.reset(ip)
		s.activateExternalRADIUSSession(w, r, ps, ch.username, ip, ch.mac, rep, ch.redirect)
		return
	}

	if ps.TOSEnabled && r.FormValue("tos") != "on" && r.FormValue("tos") != "1" {
		http.Redirect(w, r, "/portal/login?err=Please+accept+the+terms+of+service", http.StatusSeeOther)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	if s.getRadiusMode() == "external" {
		rep, rErr := s.authenticateRADIUS(username, password, ip, mac)
		if rErr != nil {
			log.Printf("netpilot radius auth (%s): %v", username, rErr)
			http.Redirect(w, r, "/portal/login?err=RADIUS+server+unreachable", http.StatusSeeOther)
			return
		}
		if rep.Challenge {
			s.recordEvent("info", "radius", fmt.Sprintf("Access-Challenge issued user=%s ip=%s", username, ip))
			tok, pErr := s.challenges.put(radiusChallenge{
				username: username,
				state:    rep.State,
				ip:       ip,
				mac:      mac,
				prompt:   rep.ReplyMessage,
				redirect: s.safePostLoginRedirect(r),
			})
			if pErr != nil {
				http.Redirect(w, r, "/portal/login?err=Could+not+start+verification", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/portal/login?challenge="+tok, http.StatusSeeOther)
			return
		}
		if !rep.Accepted {
			s.loginLimiter.recordFail(ip)
			s.recordEvent("warn", "radius", fmt.Sprintf("RADIUS login rejected user=%s ip=%s", username, ip))
			msg := rep.ReplyMessage
			if msg == "" {
				msg = "Invalid credentials"
			}
			http.Redirect(w, r, "/portal/login?err="+url.QueryEscape(msg), http.StatusSeeOther)
			return
		}
		s.loginLimiter.reset(ip)
		s.activateExternalRADIUSSession(w, r, ps, username, ip, mac, rep, "")
		return
	}

	u, err := s.Store.GetUserByUsername(username)
	if err != nil || u.Password != password {
		s.loginLimiter.recordFail(ip)
		http.Redirect(w, r, "/portal/login?err=Invalid+credentials+or+disabled", http.StatusSeeOther)
		return
	}
	s.loginLimiter.reset(ip)
	if u.PendingApproval {
		http.Redirect(w, r, "/portal/login?err=Account+pending+administrator+approval", http.StatusSeeOther)
		return
	}
	if !u.Enabled {
		http.Redirect(w, r, "/portal/login?err=Invalid+credentials+or+disabled", http.StatusSeeOther)
		return
	}
	if u.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, u.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
			http.Redirect(w, r, "/portal/login?err=Account+expired", http.StatusSeeOther)
			return
		}
	}
	if u.TrafficLimitMB > 0 && u.TrafficUsedMB >= u.TrafficLimitMB {
		http.Redirect(w, r, "/portal/login?err=Traffic+limit+reached", http.StatusSeeOther)
		return
	}

	if u.MAC != "" && mac != "" && !strings.EqualFold(u.MAC, mac) {
		http.Redirect(w, r, "/portal/login?err=MAC+mismatch", http.StatusSeeOther)
		return
	}
	if u.SharedUsers > 0 {
		if cnt, cErr := s.Store.CountActiveSessionsByUsername(u.Username, mac, ip); cErr == nil && cnt >= u.SharedUsers {
			http.Redirect(w, r, "/portal/login?err=Maximum+simultaneous+devices+reached+for+this+account", http.StatusSeeOther)
			return
		}
	}

	saved, sErr := s.Store.UpsertSessionMeta(db.Session{Username: u.Username, MAC: mac, IP: ip, AuthSource: "local"})
	if sErr != nil {
		log.Printf("netpilot: login session persist failed (%s): %v", u.Username, sErr)
		http.Redirect(w, r, "/portal/login?err=Failed+to+save+session", http.StatusSeeOther)
		return
	}
	if ps.MACCookieEnabled && mac != "" && ps.MACCookieTimeoutMin > 0 {
		_ = s.Store.UpsertMACCookie(mac, u.Username, ps.MACCookieTimeoutMin)
	}
	_ = tc.AllowClient(mac, ip)
	s.applyLimitAll(ip, u.DownloadKbps, u.UploadKbps)
	outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
	if err := pbr.ApplyClientRouteWithMAC(ip, mac, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: login pbr (%s -> %s): %v", ip, outIf, err)
	}
	if ps.RadiusAccounting {
		s.sendRadiusAccounting("Start", u.Username, saved.EffectiveAcctSessionID(), ip, mac, 0, 0, 0)
	}
	http.Redirect(w, r, s.safePostLoginRedirect(r), http.StatusSeeOther)
}

func (s *Server) handleGuestLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/portal", http.StatusSeeOther)
		return
	}
	s.mu.RLock()
	curMode := s.Mode
	s.mu.RUnlock()
	if curMode == "quota_only" {
		s.renderPortalError(w, http.StatusForbidden, "Guest login is disabled in quota-only mode.")
		return
	}
	ps := s.getPortalSettings()
	if ps.TOSEnabled && r.FormValue("tos") != "on" && r.FormValue("tos") != "1" {
		http.Redirect(w, r, "/portal?err=Please+accept+the+terms+of+service", http.StatusSeeOther)
		return
	}
	g, err := s.Store.GetGuestConfig()
	if err != nil || !g.Enabled {
		http.Redirect(w, r, "/portal?err=Guest+login+disabled", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	mac := lookupMAC(ip)
	guestName := "guest-" + strings.ReplaceAll(ip, ".", "-")
	existingGuest, gErr := s.Store.GetUserByUsername(guestName)
	if gErr != nil {
		existingGuest = &db.User{
			Username:       guestName,
			Password:       "guest",
			MAC:            mac,
			IP:             ip,
			UploadKbps:     g.UploadKbps,
			DownloadKbps:   g.DownloadKbps,
			TrafficLimitMB: g.TrafficLimitMB,
			ExpireType:     g.ExpireType,
			ExpireValue:    g.ExpireValue,
			OutgoingIface:  g.OutgoingIface,
			KillSwitch:     g.KillSwitch,
			Enabled:        true,
			IsGuest:        true,
		}
		_ = s.Store.CreateUser(existingGuest)
	} else {
		if !existingGuest.Enabled {
			http.Redirect(w, r, "/portal?err=Guest+access+is+disabled+for+this+device", http.StatusSeeOther)
			return
		}
		if existingGuest.ExpiresAt != "" {
			if exp, pErr := time.Parse(time.RFC3339, existingGuest.ExpiresAt); pErr == nil && time.Now().UTC().After(exp) {
				http.Redirect(w, r, "/portal?err=Guest+pass+expired", http.StatusSeeOther)
				return
			}
		}
		if existingGuest.TrafficLimitMB > 0 && existingGuest.TrafficUsedMB >= existingGuest.TrafficLimitMB {
			http.Redirect(w, r, "/portal?err=Guest+traffic+quota+exhausted", http.StatusSeeOther)
			return
		}
	}
	saved, sErr := s.Store.UpsertSessionMeta(db.Session{Username: guestName, MAC: mac, IP: ip, AuthSource: "guest"})
	if sErr != nil {
		log.Printf("netpilot: guest session persist failed (%s): %v", guestName, sErr)
		http.Redirect(w, r, "/portal?err=Failed+to+save+guest+session", http.StatusSeeOther)
		return
	}
	if ps.MACCookieEnabled && mac != "" && ps.MACCookieTimeoutMin > 0 {
		_ = s.Store.UpsertMACCookie(mac, guestName, ps.MACCookieTimeoutMin)
	}
	_ = tc.AllowClient(mac, ip)
	s.applyLimitAll(ip, existingGuest.DownloadKbps, existingGuest.UploadKbps)
	outIf, ks := s.effectiveOutgoing(existingGuest.OutgoingIface, existingGuest.KillSwitch)
	if err := pbr.ApplyClientRouteWithMAC(ip, mac, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: guest pbr (%s -> %s): %v", ip, outIf, err)
	}
	if ps.RadiusAccounting {
		s.sendRadiusAccounting("Start", guestName, saved.EffectiveAcctSessionID(), ip, mac, 0, 0, 0)
	}
	http.Redirect(w, r, s.safePostLoginRedirect(r), http.StatusSeeOther)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		users, err := s.Store.ListUsers()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if users == nil {
			users = []db.User{}
		}
		for i := range users {
			users[i].Password = ""
		}
		writeJSON(w, http.StatusOK, users)
	case http.MethodPost:
		var u db.User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		u.Username = strings.TrimSpace(u.Username)
		if u.Username == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username is required"})
			return
		}
		if err := s.Store.CreateUser(&u); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.syncRadius()
		s.applyUserPolicy(&u)
		u.Password = ""
		writeJSON(w, http.StatusCreated, u)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleUserByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/users/")
	if strings.HasSuffix(idStr, "/approve") {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		idPart := strings.TrimSuffix(idStr, "/approve")
		id, err := strconv.ParseInt(idPart, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
			return
		}
		existing, err := s.Store.GetUserByID(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		existing.PendingApproval = false
		existing.Enabled = true
		if existing.ExpireType != "" && existing.ExpireType != "unlimited" {
			existing.ExpiresAt = db.ComputeExpiresAt(existing.ExpireType, existing.ExpireValue, existing.ExpireCalendar, existing.ExpireDate)
		}
		if err := s.Store.UpdateUser(existing); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.syncRadius()
		s.applyUserPolicy(existing)
		existing.Password = ""
		writeJSON(w, http.StatusOK, existing)
		return
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		existing, err := s.Store.GetUserByID(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		var u db.User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		u.ID = id
		if u.Username == "" {
			u.Username = existing.Username
		}
		if u.Password == "" {
			u.Password = existing.Password
		}
		if u.MAC == "" {
			u.MAC = existing.MAC
		}
		if u.IP == "" {
			u.IP = existing.IP
		}
		if u.ExpireCalendar == "" {
			u.ExpireCalendar = existing.ExpireCalendar
		}
		if u.ExpireDate == "" {
			u.ExpireDate = existing.ExpireDate
		}
		if u.TrafficUsedMB == 0 {
			u.TrafficUsedMB = existing.TrafficUsedMB
		}
		if u.ExpiresAt == "" && u.ExpireType == existing.ExpireType && u.ExpireValue == existing.ExpireValue && u.ExpireDate == "" {
			u.ExpiresAt = existing.ExpiresAt
		}
		u.IsGuest = existing.IsGuest
		u.CreatedAt = existing.CreatedAt
		if u.Enabled {
			u.PendingApproval = false
		} else {
			u.PendingApproval = existing.PendingApproval
		}
		if err := s.Store.UpdateUser(&u); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !u.Enabled || u.PendingApproval {
			s.disconnectUserSessionsWithCause(u.Username, radius.CauseAdminReset)
		}
		s.syncRadius()
		s.applyUserPolicy(&u)
		u.Password = ""
		writeJSON(w, http.StatusOK, u)
	case http.MethodPatch:
		existing, err := s.Store.GetUserByID(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		var patch struct {
			OutgoingIface   *string `json:"outgoing_iface"`
			KillSwitch      *bool   `json:"kill_switch"`
			Enabled         *bool   `json:"enabled"`
			PendingApproval *bool   `json:"pending_approval"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if patch.OutgoingIface != nil {
			existing.OutgoingIface = strings.TrimSpace(*patch.OutgoingIface)
		}
		if patch.KillSwitch != nil {
			existing.KillSwitch = *patch.KillSwitch
		}
		if patch.Enabled != nil {
			existing.Enabled = *patch.Enabled
			if *patch.Enabled && patch.PendingApproval == nil {
				existing.PendingApproval = false
			}
		}
		if patch.PendingApproval != nil {
			existing.PendingApproval = *patch.PendingApproval
		}
		if err := s.Store.UpdateUser(existing); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !existing.Enabled || existing.PendingApproval {
			s.disconnectUserSessionsWithCause(existing.Username, radius.CauseAdminReset)
		}
		if patch.Enabled != nil || patch.PendingApproval != nil {
			s.syncRadius()
		}
		s.applyUserPolicy(existing)
		existing.Password = ""
		writeJSON(w, http.StatusOK, existing)
	case http.MethodDelete:
		existing, _ := s.Store.GetUserByID(id)
		if existing != nil {
			s.disconnectUserSessionsWithCause(existing.Username, radius.CauseAdminReset)
		}
		if err := s.Store.DeleteUser(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if existing != nil {
			ip := existing.IP
			if ip == "" && existing.MAC != "" {
				ip = lookupIPByMAC(existing.MAC)
			}
			if ip != "" {
				pbr.RemoveClientRoute(ip)
				s.removeLimitAll(ip)
			}
		}
		s.syncRadius()
		writeJSON(w, http.StatusOK, map[string]string{"deleted": idStr})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleGlobalConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		g, err := s.Store.GetGlobalConfig()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, g)
	case http.MethodPut, http.MethodPost:
		cur, err := s.Store.GetGlobalConfig()
		if err != nil {
			def := uci.DefaultConfig().Global
			cur = &def
		}
		var req db.GlobalConfig
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		// Reset window timestamp if period changed
		if req.Period == "" {
			req.Period = cur.Period
		}
		if req.Period != cur.Period {
			req.PeriodResetAt = db.NextPeriodReset(req.Period, time.Now())
		} else {
			req.PeriodResetAt = cur.PeriodResetAt
		}
		if err := s.Store.UpdateGlobalConfig(&req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = uci.SaveGlobal("netpilot", req)
		s.reapplyActivePolicies()
		writeJSON(w, http.StatusOK, req)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleGlobalReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	g, err := s.Store.GetGlobalConfig()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	g.PeriodResetAt = db.NextPeriodReset(g.Period, time.Now())
	_ = s.Store.UpdateGlobalConfig(g)
	if err := s.Store.ResetAllGlobalDeviceUsage(g.PeriodResetAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.reapplyActivePolicies()
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Store.ListDevices()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if len(list) == 0 {
			s.mu.RLock()
			mode := s.Mode
			s.mu.RUnlock()
			if mode == "quota_only" {
				s.enforceDevices(devices.DiscoverLive(s.getIfaces()))
				if refreshed, rErr := s.Store.ListDevices(); rErr == nil {
					list = refreshed
				}
			}
		}
		if list == nil {
			list = []db.Device{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var d db.Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		d.MAC = strings.ToLower(strings.TrimSpace(d.MAC))
		d.IP = strings.TrimSpace(d.IP)
		d.Hostname = strings.TrimSpace(d.Hostname)
		d.DUID = strings.TrimSpace(d.DUID)
		if d.MAC == "" && d.IP == "" && d.Hostname == "" && d.DUID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provide at least mac, duid, ip, or hostname"})
			return
		}
		d.IsRandomizedMAC = devices.IsRandomizedMAC(d.MAC)
		if d.Model == "" {
			d.Model = devices.DetectModel(d.MAC, d.Hostname)
		}
		if d.Name == "" {
			if d.Hostname != "" {
				d.Name = d.Hostname
			} else if d.IP != "" {
				d.Name = d.IP
			} else if d.MAC != "" {
				d.Name = d.MAC
			} else {
				d.Name = d.DUID
			}
		}
		d.Enabled = true
		if err := s.Store.CreateDevice(&d); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.SyncDHCP {
			_ = devices.UpsertDHCPStaticLease(&d)
		}
		s.reapplyActivePolicies()
		writeJSON(w, http.StatusCreated, d)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleDeviceByID(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/devices/")
	isReset := false
	if strings.HasSuffix(trimmed, "/reset") {
		isReset = true
		trimmed = strings.TrimSuffix(trimmed, "/reset")
	}
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if isReset {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		d, err := s.Store.GetDeviceByID(id)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		nextReset := db.NextPeriodReset(d.Period, time.Now())
		if d.Policy == "global" {
			if g, err := s.Store.GetGlobalConfig(); err == nil {
				nextReset = g.PeriodResetAt
			}
		}
		if err := s.Store.ResetDeviceUsage(id, nextReset); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.reapplyActivePolicies()
		updated, _ := s.Store.GetDeviceByID(id)
		writeJSON(w, http.StatusOK, updated)
		return
	}

	switch r.Method {
	case http.MethodPut:
		var d db.Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.enforceMu.Lock()
		existing, err := s.Store.GetDeviceByID(id)
		if err != nil {
			s.enforceMu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		d.ID = id
		d.MAC = strings.ToLower(strings.TrimSpace(d.MAC))
		d.IP = strings.TrimSpace(d.IP)
		d.Hostname = strings.TrimSpace(d.Hostname)
		d.DUID = strings.TrimSpace(d.DUID)
		if d.Name == "" {
			d.Name = existing.Name
		}
		if d.MAC == "" {
			d.MAC = existing.MAC
		}
		if d.IP == "" {
			d.IP = existing.IP
		}
		if d.DUID == "" {
			d.DUID = existing.DUID
		}
		if d.Model == "" {
			d.Model = devices.DetectModel(d.MAC, d.Hostname)
		}
		d.IsRandomizedMAC = devices.IsRandomizedMAC(d.MAC)
		d.IsStaticIP = existing.IsStaticIP
		d.ClientID = existing.ClientID
		d.BytesUsed = existing.BytesUsed
		d.TrafficUsedMB = existing.TrafficUsedMB
		d.LastNftIn = existing.LastNftIn
		d.LastNftOut = existing.LastNftOut
		d.Online = existing.Online
		d.LastSeen = existing.LastSeen
		d.CreatedAt = existing.CreatedAt
		if d.Period == "" {
			d.Period = existing.Period
		}
		if d.Period == existing.Period && existing.PeriodResetAt != "" {
			d.PeriodResetAt = existing.PeriodResetAt
		} else if d.Policy == "custom" && d.Period != "" {
			d.PeriodResetAt = db.NextPeriodReset(d.Period, time.Now())
		}
		if err := s.Store.UpdateDevice(&d); err != nil {
			s.enforceMu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if d.SyncDHCP {
			_ = devices.UpsertDHCPStaticLease(&d)
		} else if existing.SyncDHCP && !d.SyncDHCP {
			_ = devices.DeleteDHCPStaticLease(d.ID)
		}
		s.enforceMu.Unlock()
		if d.Policy == "unmanaged" && d.IP != "" {
			pbr.RemoveClientRoute(d.IP)
			s.removeLimitAll(d.IP)
			tc.ClearClientRules(d.IP)
		}
		s.reapplyActivePolicies()
		writeJSON(w, http.StatusOK, d)
	case http.MethodPatch:
		s.enforceMu.Lock()
		existing, err := s.Store.GetDeviceByID(id)
		if err != nil {
			s.enforceMu.Unlock()
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		var patch struct {
			Name           *string `json:"name"`
			MatchMode      *string `json:"match_mode"`
			Policy         *string `json:"policy"`
			DownloadKbps   *int    `json:"download_kbps"`
			UploadKbps     *int    `json:"upload_kbps"`
			TrafficLimitMB *int64  `json:"traffic_limit_mb"`
			Period         *string `json:"period"`
			OutgoingIface  *string `json:"outgoing_iface"`
			KillSwitch     *bool   `json:"kill_switch"`
			Enabled        *bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			s.enforceMu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if patch.Name != nil {
			existing.Name = strings.TrimSpace(*patch.Name)
		}
		if patch.MatchMode != nil {
			existing.MatchMode = strings.TrimSpace(*patch.MatchMode)
		}
		if patch.Policy != nil {
			existing.Policy = strings.TrimSpace(*patch.Policy)
		}
		if patch.DownloadKbps != nil {
			existing.DownloadKbps = *patch.DownloadKbps
		}
		if patch.UploadKbps != nil {
			existing.UploadKbps = *patch.UploadKbps
		}
		if patch.TrafficLimitMB != nil {
			existing.TrafficLimitMB = *patch.TrafficLimitMB
		}
		if patch.Period != nil {
			p := strings.TrimSpace(*patch.Period)
			if p != existing.Period {
				existing.Period = p
				existing.PeriodResetAt = db.NextPeriodReset(p, time.Now())
			}
		}
		if patch.OutgoingIface != nil {
			existing.OutgoingIface = strings.TrimSpace(*patch.OutgoingIface)
		}
		if patch.KillSwitch != nil {
			existing.KillSwitch = *patch.KillSwitch
		}
		if patch.Enabled != nil {
			existing.Enabled = *patch.Enabled
		}
		if err := s.Store.UpdateDevice(existing); err != nil {
			s.enforceMu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.enforceMu.Unlock()
		if existing.Policy == "unmanaged" && existing.IP != "" {
			pbr.RemoveClientRoute(existing.IP)
			s.removeLimitAll(existing.IP)
			tc.ClearClientRules(existing.IP)
		}
		s.reapplyActivePolicies()
		writeJSON(w, http.StatusOK, existing)
	case http.MethodDelete:
		existing, _ := s.Store.GetDeviceByID(id)
		if err := s.Store.DeleteDevice(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = devices.DeleteDHCPStaticLease(id)
		if existing != nil {
			if existing.IP != "" {
				pbr.RemoveClientRoute(existing.IP)
				s.removeLimitAll(existing.IP)
				tc.ClearClientRules(existing.IP)
			}
			if existing.MAC != "" {
				tc.ClearClientRulesForMAC(existing.MAC)
			}
		}
		s.reapplyActivePolicies()
		writeJSON(w, http.StatusOK, map[string]string{"deleted": trimmed})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleGuestConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		g, err := s.Store.GetGuestConfig()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, g)
	case http.MethodPut, http.MethodPost:
		cur, err := s.Store.GetGuestConfig()
		if err != nil {
			def := uci.DefaultConfig().Guest
			cur = &def
		}
		var req struct {
			Enabled         *bool  `json:"enabled"`
			AllowRegister   *bool  `json:"allow_register"`
			RequireApproval *bool  `json:"require_approval"`
			UploadKbps      int    `json:"upload_kbps"`
			DownloadKbps    int    `json:"download_kbps"`
			TrafficLimitMB  int64  `json:"traffic_limit_mb"`
			ExpireType      string `json:"expire_type"`
			ExpireValue     int    `json:"expire_value"`
			OutgoingIface   string `json:"outgoing_iface"`
			KillSwitch      *bool  `json:"kill_switch"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		g := db.GuestConfig{
			Enabled:         cur.Enabled,
			AllowRegister:   cur.AllowRegister,
			RequireApproval: cur.RequireApproval,
			UploadKbps:      req.UploadKbps,
			DownloadKbps:    req.DownloadKbps,
			TrafficLimitMB:  req.TrafficLimitMB,
			ExpireType:      req.ExpireType,
			ExpireValue:     req.ExpireValue,
			OutgoingIface:   req.OutgoingIface,
			KillSwitch:      cur.KillSwitch,
		}
		if req.Enabled != nil {
			g.Enabled = *req.Enabled
		}
		if req.AllowRegister != nil {
			g.AllowRegister = *req.AllowRegister
		}
		if req.RequireApproval != nil {
			g.RequireApproval = *req.RequireApproval
		}
		if req.KillSwitch != nil {
			g.KillSwitch = *req.KillSwitch
		}
		if err := s.Store.UpdateGuestConfig(&g); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = uci.SaveGuest("netpilot", g)
		writeJSON(w, http.StatusOK, g)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.Store.ListActiveSessions()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if sessions == nil {
		sessions = []db.Session{}
	}
	writeJSON(w, http.StatusOK, sessions)
}

func (s *Server) handleWizard(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{
			"dependencies":            radius.CheckDependencies(),
			"conflicts":               radius.CheckConflicts(),
			"pkg_manager":             radius.PkgManager(),
			"openwrt_major":           radius.OpenWrtMajor(),
			"admin_handled_by_bridge": true,
		})
		return
	}
	if r.Method == http.MethodPost {
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"config_fixed":    false,
			"service_ready":   false,
			"bridge_required": true,
			"messages": []string{
				"NetPilot Core is a RADIUS Client / NAS and never installs packages, edits /etc/freeradius3, modifies SQL schemas, or restarts radiusd.",
				"The RADIUS Server remains owned and managed by its administrator.",
				"For explicitly reviewed and approved local provisioning, preview first with: netpilot-radius-bridge wizard -dir /etc/freeradius3 -backend <files|sqlite|mysql|postgresql>",
			},
		})
		return
	}
	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (s *Server) applyLimitAll(ip string, downKbps, upKbps int) {
	if err := s.applyLimitAllErr(ip, downKbps, upKbps); err != nil {
		log.Printf("netpilot tc: limit %s (%d/%d kbps): %v", ip, downKbps, upKbps, err)
	}
}

func (s *Server) applyLimitAllErr(ip string, downKbps, upKbps int) error {
	s.mu.RLock()
	ifaces := append([]string(nil), s.Ifaces...)
	fn := s.ApplyLimitFn
	s.mu.RUnlock()
	if fn == nil {
		fn = tc.ApplyLimit
	}
	var firstErr error
	for _, ifc := range ifaces {
		if err := fn(ifc, ip, downKbps, upKbps); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", ifc, err)
		}
	}
	return firstErr
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		var avail []string
		if ifaces, err := net.Interfaces(); err == nil {
			for _, ifc := range ifaces {
				if ifc.Name != "lo" {
					avail = append(avail, ifc.Name)
				}
			}
		}
		s.mu.RLock()
		selected := append([]string(nil), s.Ifaces...)
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"available":          avail,
			"selected":           selected,
			"outgoing_available": pbr.ListOutgoing(selected),
		})
	case http.MethodPut, http.MethodPost:
		var req struct {
			Selected []string `json:"selected"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if len(req.Selected) == 0 {
			req.Selected = []string{"br-lan"}
		}
		s.mu.Lock()
		s.Ifaces = req.Selected
		s.mu.Unlock()
		_ = uci.SaveIfaces("netpilot", req.Selected)
		s.syncLocalTrafficPolicy()
		s.syncPortalFirewall()
		writeJSON(w, http.StatusOK, map[string]any{"selected": req.Selected})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCerts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.Certs.Status())
	case http.MethodPost, http.MethodPut:
		var req struct {
			CertPEM string `json:"cert_pem"`
			KeyPEM  string `json:"key_pem"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.Certs.SaveCustom(req.CertPEM, req.KeyPEM); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if s.OnCertReady != nil {
			s.OnCertReady()
		}
		writeJSON(w, http.StatusOK, s.Certs.Status())
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleCertsACME(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req certs.ACMERequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	out, err := s.Certs.IssueACME(req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":  err.Error(),
			"output": out,
		})
		return
	}
	if s.OnCertReady != nil {
		s.OnCertReady()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": s.Certs.Status(),
		"output": out,
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, uci.Load("netpilot"))
	case http.MethodPut, http.MethodPost:
		cur := uci.Load("netpilot")
		var req struct {
			Enabled              *bool    `json:"enabled"`
			Mode                 string   `json:"mode"`
			Listen               string   `json:"listen"`
			TLSListen            string   `json:"tls_listen"`
			RadiusMode           string   `json:"radius_mode"`
			RadiusServer         string   `json:"radius_server"`
			RadiusAcctServer     *string  `json:"radius_acct_server"`
			RadiusAuthPort       int      `json:"radius_auth_port"`
			RadiusAcctPort       int      `json:"radius_acct_port"`
			RadiusCoAListen      *string  `json:"radius_coa_listen"`
			RadiusCoAClients     *string  `json:"radius_coa_clients"`
			RadiusNASID          string   `json:"radius_nas_id"`
			RadiusNASIP          *string  `json:"radius_nas_ip"`
			RadiusSecret         string   `json:"radius_secret"`
			RadiusRequireMsgAuth *bool    `json:"radius_require_msg_auth"`
			RadiusAcctOnOff      *bool    `json:"radius_acct_on_off"`
			Ifaces               []string `json:"ifaces"`
			DefaultOutgoing      *string  `json:"default_outgoing"`
			DefaultKillSwitch    *bool    `json:"default_kill_switch"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.Mode != "" {
			cur.Mode = req.Mode
		}
		prevListen := cur.Listen
		prevTLSListen := cur.TLSListen
		if req.Listen != "" {
			norm, err := uci.NormalizeListenAddr(req.Listen)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			cur.Listen = norm
		}
		if req.TLSListen != "" {
			norm, err := uci.NormalizeListenAddr(req.TLSListen)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			cur.TLSListen = norm
		}
		prevCoA := cur.RadiusCoAListen
		prevCoAClients := cur.RadiusCoAClients
		prevReqMA := cur.RadiusRequireMsgAuth
		if req.RadiusMode != "" {
			cur.RadiusMode = uci.NormalizeRadiusMode(req.RadiusMode)
		}
		if req.RadiusServer != "" {
			cur.RadiusServer = strings.TrimSpace(req.RadiusServer)
		}
		if req.RadiusAcctServer != nil {
			cur.RadiusAcctServer = strings.TrimSpace(*req.RadiusAcctServer)
		}
		if req.RadiusAuthPort > 0 && req.RadiusAuthPort <= 65535 {
			cur.RadiusAuthPort = req.RadiusAuthPort
		}
		if req.RadiusAcctPort > 0 && req.RadiusAcctPort <= 65535 {
			cur.RadiusAcctPort = req.RadiusAcctPort
		}
		if req.RadiusCoAListen != nil {
			cur.RadiusCoAListen = strings.TrimSpace(*req.RadiusCoAListen)
		}
		if req.RadiusCoAClients != nil {
			cur.RadiusCoAClients = strings.TrimSpace(*req.RadiusCoAClients)
		}
		if req.RadiusNASID != "" {
			cur.RadiusNASID = strings.TrimSpace(req.RadiusNASID)
		}
		if req.RadiusNASIP != nil {
			cur.RadiusNASIP = strings.TrimSpace(*req.RadiusNASIP)
		}
		if req.RadiusRequireMsgAuth != nil {
			cur.RadiusRequireMsgAuth = *req.RadiusRequireMsgAuth
		}
		if req.RadiusAcctOnOff != nil {
			cur.RadiusAcctOnOff = *req.RadiusAcctOnOff
		}
		restartRequired := (cur.Listen != prevListen) || (cur.TLSListen != prevTLSListen) || (cur.RadiusCoAListen != prevCoA) || (cur.RadiusCoAClients != prevCoAClients) || (cur.RadiusRequireMsgAuth != prevReqMA)
		if req.RadiusSecret != "" {
			cur.RadiusSecret = req.RadiusSecret
		}
		if len(req.Ifaces) > 0 {
			cur.Ifaces = req.Ifaces
		}
		if req.Enabled != nil {
			cur.Enabled = *req.Enabled
		}
		if req.DefaultOutgoing != nil {
			cur.DefaultOutgoing = strings.TrimSpace(*req.DefaultOutgoing)
		}
		if req.DefaultKillSwitch != nil {
			cur.DefaultKillSwitch = *req.DefaultKillSwitch
		}
		if err := uci.SaveMain("netpilot", cur); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.mu.Lock()
		prevMode := s.Mode
		s.Mode = cur.Mode
		s.RadiusMode = uci.NormalizeRadiusMode(cur.RadiusMode)
		s.RadiusServer = cur.RadiusServer
		s.RadiusAcctServer = cur.RadiusAcctServer
		s.RadiusAuthPort = cur.RadiusAuthPort
		s.RadiusAcctPort = cur.RadiusAcctPort
		s.RadiusCoAListen = cur.RadiusCoAListen
		s.RadiusCoAClients = cur.RadiusCoAClients
		s.RadiusNASID = cur.RadiusNASID
		s.RadiusNASIP = cur.RadiusNASIP
		s.RadiusRequireMsgAuth = cur.RadiusRequireMsgAuth
		s.RadiusAcctOnOff = cur.RadiusAcctOnOff
		s.RadiusSecret = cur.RadiusSecret
		s.DefaultOutgoing = cur.DefaultOutgoing
		s.DefaultKillSwitch = cur.DefaultKillSwitch
		s.ListenPort = uci.ExtractPort(cur.Listen, s.ListenPort)
		s.TLSListenPort = uci.ExtractPort(cur.TLSListen, s.TLSListenPort)
		if len(cur.Ifaces) > 0 {
			s.Ifaces = cur.Ifaces
		}
		s.mu.Unlock()
		if prevMode == "quota_only" && cur.Mode != "quota_only" {
			s.clearDeviceEnforcement()
		}
		if req.Enabled != nil && !*req.Enabled {
			s.setDisabled(true)
			s.StopEnforcer()
			s.CleanupNetworking()
		} else {
			if req.Enabled != nil && *req.Enabled {
				s.setDisabled(false)
			}
			if !s.isDisabled() && !restartRequired {
				// Apply mode/firewall/policy transitions asynchronously so PUT /api/config
				// returns immediately instead of stalling the browser and causing Failed to fetch.
				go s.applyConfigTransition(prevMode, cur.Mode)
			}
		}
		writeJSON(w, http.StatusOK, struct {
			uci.Config
			RestartRequired bool `json:"restart_required"`
		}{
			Config:          cur,
			RestartRequired: restartRequired,
		})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) applyConfigTransition(prevMode, nextMode string) {
	s.cleanupMu.RLock()
	defer s.cleanupMu.RUnlock()
	if s.isDisabled() {
		return
	}
	tc.InvalidateCache()
	pbr.InvalidateCache()
	if prevMode == "quota_only" && nextMode != "quota_only" {
		s.clearDeviceEnforcement()
	}
	if prevMode != nextMode {
		s.syncOption114("")
	}
	s.syncLocalTrafficPolicy()
	s.syncPortalFirewall()
	if nextMode != "quota_only" {
		s.syncRadius()
	}
	s.reapplyActivePolicies()
}

func (s *Server) setDisabled(v bool) {
	s.mu.Lock()
	s.disabled = v
	s.mu.Unlock()
}

func (s *Server) isDisabled() bool {
	s.mu.RLock()
	v := s.disabled
	s.mu.RUnlock()
	return v
}

// DefaultNetworkCleanupTimeout is the aggregate shared Context deadline for the entire
// network cleanup stage across PBR, tc/nft/iptables, and DHCP Option 114.
const DefaultNetworkCleanupTimeout = 10 * time.Second

// CleanupNetworking removes all NetPilot firewall chains/tables, foreign table hooks,
// PBR ip rules/tables, NetPilot tc qdiscs, and DHCP Option 114 without needing SQLite.
func CleanupNetworking(ifaces []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultNetworkCleanupTimeout)
	defer cancel()
	return CleanupNetworkingContext(ctx, ifaces)
}

// CleanupNetworkingContext runs the complete network cleanup stage under ONE shared Context
// deadline, running independent subsystems best-effort and aggregating all errors.
func CleanupNetworkingContext(ctx context.Context, ifaces []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("network cleanup canceled before start: %w", err)
	}
	if err := pbr.CleanupAllContext(ctx); err != nil {
		errs = append(errs, fmt.Errorf("pbr cleanup: %w", err))
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("tc/nft cleanup skipped (deadline exceeded): %w", err))
	} else if err := tc.CleanupAllContext(ctx, ifaces); err != nil {
		errs = append(errs, fmt.Errorf("tc/nft cleanup: %w", err))
	}
	if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("dhcp option114 cleanup skipped (deadline exceeded): %w", err))
	} else if err := uci.SyncDHCPCaptiveOption114ContextRequired(ctx, "", false, true); err != nil {
		errs = append(errs, fmt.Errorf("dhcp option114 cleanup: %w", err))
	}
	return errors.Join(errs...)
}

func lockRWMutexWriteContext(ctx context.Context, mu *sync.RWMutex) error {
	if ctx == nil {
		mu.Lock()
		return nil
	}
	for {
		if mu.TryLock() {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		t := time.NewTimer(5 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

// CleanupNetworking stops enforcement races and restores router networking to its pre-NetPilot state.
func (s *Server) CleanupNetworking() error {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultNetworkCleanupTimeout)
	defer cancel()
	return s.CleanupNetworkingContext(ctx)
}

// CleanupNetworkingContext acquires cleanupMu within ctx and runs the full cleanup stage
// under that single shared Context deadline.
func (s *Server) CleanupNetworkingContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := lockRWMutexWriteContext(ctx, &s.cleanupMu); err != nil {
		return fmt.Errorf("network cleanup lock timeout: %w", err)
	}
	defer s.cleanupMu.Unlock()
	return CleanupNetworkingContext(ctx, s.effectiveIfaces())
}

func (s *Server) StartEnforcer(interval time.Duration) {
	s.StartEnforcerCtx(context.Background(), interval)
}

func (s *Server) StartEnforcerCtx(ctx context.Context, interval time.Duration) {
	ectx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.enforcerCancel = cancel
	s.mu.Unlock()

	ticker := time.NewTicker(interval)
	s.enforcerWG.Add(1)
	go func() {
		defer s.enforcerWG.Done()
		defer ticker.Stop()
		s.enforceTick()
		for {
			select {
			case <-ectx.Done():
				return
			case <-ticker.C:
				if ectx.Err() != nil {
					return
				}
				s.enforceTick()
			}
		}
	}()
}

// StopEnforcer cancels the background enforcement loop and waits for any active tick to exit.
func (s *Server) StopEnforcer() {
	_ = s.StopEnforcerWithTimeout(0)
}

// StopEnforcerWithTimeout cancels the background enforcement loop and waits up to timeout
// for any active tick to exit. If timeout <= 0, it waits indefinitely.
func (s *Server) StopEnforcerWithTimeout(timeout time.Duration) error {
	s.mu.Lock()
	cancel := s.enforcerCancel
	s.enforcerCancel = nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if timeout <= 0 {
		s.enforcerWG.Wait()
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.enforcerWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return fmt.Errorf("timed out after %s waiting for active enforcer tick", timeout)
	}
}

func (s *Server) clearDeviceEnforcement() {
	devs, err := s.Store.ListDevices()
	if err == nil {
		for _, d := range devs {
			if d.IP != "" {
				pbr.RemoveClientRoute(d.IP)
				s.removeLimitAll(d.IP)
				// Clear Mode-A block rule without polluting Mode-B @allowed_macs
				_ = tc.AllowClient("", d.IP)
			}
		}
	}
	var keepMACs []string
	if sessions, err := s.Store.ListActiveSessions(); err == nil {
		for _, sess := range sessions {
			if sess.MAC != "" {
				keepMACs = append(keepMACs, sess.MAC)
			}
		}
	}
	tc.ResetAllowedMACs(keepMACs)
}

func (s *Server) syncPortalFirewall() {
	s.mu.RLock()
	mode := s.Mode
	port := s.ListenPort
	s.mu.RUnlock()
	ifaces := s.effectiveIfaces()
	if port == "" {
		port = "8085"
	}
	if mode == "quota_only" {
		tc.DisablePortalFirewall()
		return
	}
	tc.EnablePortalFirewall(ifaces, port)
}

func (s *Server) listSanitizedUsers() []db.User {
	users, err := s.Store.ListUsers()
	if err != nil || users == nil {
		return []db.User{}
	}
	for i := range users {
		users[i].Password = ""
	}
	return users
}

func (s *Server) healthSnapshot() map[string]any {
	s.mu.RLock()
	httpPort := s.ListenPort
	tlsPort := s.TLSListenPort
	s.mu.RUnlock()
	return map[string]any{
		"status":          "ok",
		"listen_port":     httpPort,
		"tls_listen_port": tlsPort,
		"tls_ready":       s.Certs.Status().Present,
	}
}

// handleLive returns fast-changing telemetry for periodic UI refresh in a single HTTP request.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sessions, _ := s.Store.ListActiveSessions()
	if sessions == nil {
		sessions = []db.Session{}
	}
	devs, _ := s.Store.ListDevices()
	if devs == nil {
		devs = []db.Device{}
	}
	gCfg, _ := s.Store.GetGlobalConfig()
	if gCfg == nil {
		def := uci.DefaultConfig().Global
		gCfg = &def
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"users":    s.listSanitizedUsers(),
		"sessions": sessions,
		"devices":  devs,
		"global":   gCfg,
		"health":   s.healthSnapshot(),
	})
}

// handleBootstrap returns all initial LuCI admin view data in one HTTP round-trip
// to avoid HTTP/1.1 connection queuing and ubus auth stampedes on page load.
func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sessions, _ := s.Store.ListActiveSessions()
	if sessions == nil {
		sessions = []db.Session{}
	}
	devs, _ := s.Store.ListDevices()
	if devs == nil {
		devs = []db.Device{}
	}
	guest, _ := s.Store.GetGuestConfig()
	if guest == nil {
		def := uci.DefaultConfig().Guest
		guest = &def
	}
	gCfg, _ := s.Store.GetGlobalConfig()
	if gCfg == nil {
		def := uci.DefaultConfig().Global
		gCfg = &def
	}
	wg, _ := s.Store.ListWalledGarden()
	if wg == nil {
		wg = []db.WalledGardenEntry{}
	}
	profiles, _ := s.Store.ListProfiles()
	if profiles == nil {
		profiles = []db.Profile{}
	}
	vouchers, _ := s.Store.ListVouchers()
	if vouchers == nil {
		vouchers = []db.Voucher{}
	}
	zones, _ := s.Store.ListZones()
	if zones == nil {
		zones = []db.Zone{}
	}
	var avail []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if ifc.Name != "lo" {
				avail = append(avail, ifc.Name)
			}
		}
	}
	s.mu.RLock()
	selected := append([]string(nil), s.Ifaces...)
	s.mu.RUnlock()
	certStatus := s.Certs.Status()
	s.mu.RLock()
	httpPort := s.ListenPort
	tlsPort := s.TLSListenPort
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"users":    s.listSanitizedUsers(),
		"guest":    guest,
		"sessions": sessions,
		"wizard": map[string]any{
			"dependencies":  radius.CheckDependencies(),
			"conflicts":     radius.CheckConflicts(),
			"pkg_manager":   radius.PkgManager(),
			"openwrt_major": radius.OpenWrtMajor(),
		},
		"interfaces": map[string]any{
			"available":          avail,
			"selected":           selected,
			"outgoing_available": pbr.ListOutgoing(selected),
		},
		"certs":           certStatus,
		"time":            cal.FormatAll(time.Now()),
		"theme":           s.getThemeStatus(),
		"config":          uci.Load("netpilot"),
		"global":          gCfg,
		"devices":         devs,
		"portal_settings": s.getPortalSettings(),
		"walled_garden":   wg,
		"profiles":        profiles,
		"vouchers":        vouchers,
		"zones":           zones,
		"health": map[string]any{
			"status":          "ok",
			"listen_port":     httpPort,
			"tls_listen_port": tlsPort,
			"tls_ready":       certStatus.Present,
		},
	})
}

func (s *Server) enforceTick() {
	s.cleanupMu.RLock()
	defer s.cleanupMu.RUnlock()
	if s.isDisabled() {
		return
	}
	// Periodically verify nft table existence and refresh PBR caches so external
	// firewall/Passwall reloads or DHCP gateway updates self-heal within ~60s.
	s.verifyTickCount++
	if s.verifyTickCount%12 == 0 {
		tc.VerifyTableAlive()
		pbr.InvalidateCache()
	}
	s.syncLocalTrafficPolicy()
	s.syncPortalFirewall()
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	if mode != "quota_only" {
		s.restoredOnce.Do(func() {
			s.restoreActiveSessions()
			s.syncOption114("")
		})
		if s.wgTickCount%12 == 0 {
			go s.syncWalledGardenFirewall()
		}
		s.wgTickCount++
	}
	if mode == "quota_only" {
		s.enforceDevices(devices.DiscoverLive(s.getIfaces()))
		return
	}
	var observed []devices.ObservedHost
	if mode == "hybrid" {
		observed = devices.DiscoverLive(s.effectiveIfaces())
		// Reconcile devices and apply exempt/custom/blocked rules alongside captive sessions
		s.enforceHybridDevices(observed)
	}

	ps := s.getPortalSettings()
	s.acctTickCount++
	sendInterim := ps.RadiusAccounting && (s.acctTickCount%12 == 0)

	// Always reconcile pending Stop intents and drain Accounting Outbox retries even when zero sessions are active.
	s.reconcilePendingStops()
	s.processAccountingOutbox()

	sessions, err := s.Store.ListActiveSessions()
	if err != nil {
		return
	}
	if len(sessions) == 0 {
		return
	}
	users, _ := s.Store.ListUsers()
	userByName := make(map[string]*db.User, len(users))
	for i := range users {
		userByName[users[i].Username] = &users[i]
	}
	dlBytes, ulBytes := tc.ReadAllClientBytes()

	var aliveByIP map[string]bool
	var aliveByMAC map[string]bool
	if ps.KeepaliveTimeoutMin > 0 {
		if len(observed) > 0 {
			aliveByIP = make(map[string]bool, len(observed))
			aliveByMAC = make(map[string]bool, len(observed))
			for _, h := range observed {
				if h.IP != "" {
					aliveByIP[h.IP] = true
				}
				if h.MAC != "" {
					aliveByMAC[strings.ToLower(h.MAC)] = true
				}
			}
		} else {
			aliveByIP, aliveByMAC = loadNeighborAliveMaps()
		}
	}

	now := time.Now().UTC()
	activeRoutes := map[string]pbr.RouteSpec{}
	for _, sess := range sessions {
		newIn := dlBytes[sess.IP]
		newOut := ulBytes[sess.IP]
		if newIn != sess.BytesIn || newOut != sess.BytesOut || isStaleRFC3339(sess.LastSeen, now, 60*time.Second) {
			if newIn > 0 || newOut > 0 {
				_ = s.Store.UpdateSessionTraffic(sess.ID, sess.Username, newIn, newOut, sess.BytesIn, sess.BytesOut)
			}
		}
		u, ok := userByName[sess.Username]
		isRemoteRADIUS := sess.AuthSource == "radius"
		if !ok && !isRemoteRADIUS {
			continue
		}
		var downKbps, upKbps int
		var limitBytes int64
		var userOutIf string
		var userKS bool
		var expired, disabledUser, forceOverQuota bool
		if isRemoteRADIUS {
			downKbps = sess.DownloadKbps
			upKbps = sess.UploadKbps
			limitBytes = sess.TrafficLimitBytes
			userOutIf = sess.OutgoingIface
			userKS = sess.KillSwitch
			if sess.SessionTimeoutSec > 0 {
				if st, pErr := time.Parse(time.RFC3339, sess.StartedAt); pErr == nil && now.Sub(st) >= time.Duration(sess.SessionTimeoutSec)*time.Second {
					expired = true
				}
			}
		} else {
			downKbps = u.DownloadKbps
			upKbps = u.UploadKbps
			if u.TrafficLimitMB > 0 {
				limitBytes = u.TrafficLimitMB * 1024 * 1024
			}
			userOutIf = u.OutgoingIface
			userKS = u.KillSwitch
			disabledUser = !u.Enabled
			if newIn+newOut > sess.BytesIn+sess.BytesOut {
				crossedMB := ((newIn + newOut) / (1024 * 1024)) - ((sess.BytesIn + sess.BytesOut) / (1024 * 1024))
				if crossedMB > 0 {
					u.TrafficUsedMB += crossedMB
				}
			}
			if u.ExpiresAt != "" {
				if exp, err := time.Parse(time.RFC3339, u.ExpiresAt); err == nil && now.After(exp) {
					expired = true
				}
			}
			if u.TrafficLimitMB > 0 && u.TrafficUsedMB >= u.TrafficLimitMB {
				forceOverQuota = true
			}
		}
		overQuota := forceOverQuota || (limitBytes > 0 && (newIn+newOut) >= limitBytes)
		if disabledUser || expired || overQuota {
			log.Printf("netpilot: blocking session user=%s ip=%s mac=%s (source=%s disabled=%v expired=%v overQuota=%v)",
				sess.Username, sess.IP, sess.MAC, sess.AuthSource, disabledUser, expired, overQuota)
			cause := radius.CauseSessionTimeout
			if disabledUser {
				cause = radius.CauseAdminReset
			}
			s.disconnectSessionWithCause(&sess, true, cause)
			_ = tc.BlockClient(sess.MAC, sess.IP)
			continue
		}
		// Idle Timeout check (session-level RADIUS Idle-Timeout takes precedence over global setting)
		idleSec := ps.IdleTimeoutMin * 60
		if sess.IdleTimeoutSec > 0 {
			idleSec = sess.IdleTimeoutSec
		}
		if idleSec > 0 {
			lastAct := sess.LastActivityAt
			if lastAct == "" {
				lastAct = sess.StartedAt
			}
			if newIn > sess.BytesIn || newOut > sess.BytesOut {
				lastAct = now.Format(time.RFC3339)
			}
			if t, pErr := time.Parse(time.RFC3339, lastAct); pErr == nil && now.Sub(t) >= time.Duration(idleSec)*time.Second {
				log.Printf("netpilot: idle timeout user=%s ip=%s mac=%s", sess.Username, sess.IP, sess.MAC)
				s.disconnectSessionWithCause(&sess, false, radius.CauseIdleTimeout)
				continue
			}
		}
		// Keepalive Timeout check (using pre-fetched neighbor snapshot instead of per-session fork)
		if ps.KeepaliveTimeoutMin > 0 && !isClientInAliveMaps(aliveByIP, aliveByMAC, sess.IP, sess.MAC) {
			if t, pErr := time.Parse(time.RFC3339, sess.LastSeen); pErr == nil && now.Sub(t) >= time.Duration(ps.KeepaliveTimeoutMin)*time.Minute {
				log.Printf("netpilot: keepalive timeout user=%s ip=%s mac=%s", sess.Username, sess.IP, sess.MAC)
				s.disconnectSessionWithCause(&sess, false, radius.CauseLostCarrier)
				continue
			}
		}
		shouldInterim := sendInterim
		if isRemoteRADIUS && sess.InterimIntervalSec > 0 {
			ticks := sess.InterimIntervalSec / 5
			if ticks < 1 {
				ticks = 1
			}
			shouldInterim = (s.acctTickCount % ticks) == 0
		} else if isRemoteRADIUS {
			shouldInterim = s.acctTickCount%12 == 0
		}
		if shouldInterim {
			dur := 0
			if st, pErr := time.Parse(time.RFC3339, sess.StartedAt); pErr == nil {
				dur = int(now.Sub(st).Seconds())
			}
			s.sendRadiusAccounting("Interim-Update", sess.Username, sess.EffectiveAcctSessionID(), sess.IP, sess.MAC, newIn, newOut, dur)
		}
		if sess.IP != "" && (downKbps > 0 || upKbps > 0) {
			s.applyLimitAll(sess.IP, downKbps, upKbps)
		}
		outIf, ks := s.effectiveOutgoing(userOutIf, userKS)
		if outIf != "" && sess.IP != "" {
			activeRoutes[sess.IP] = pbr.RouteSpec{OutgoingIface: outIf, KillSwitch: ks, MAC: sess.MAC}
		}
	}
	if len(activeRoutes) > 0 {
		pbr.SyncAll(activeRoutes, s.getIfaces())
	}
}

func isStaleRFC3339(ts string, now time.Time, maxAge time.Duration) bool {
	if ts == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return true
	}
	return now.Sub(t) >= maxAge
}

func loadNeighborAliveMaps() (map[string]bool, map[string]bool) {
	byIP := map[string]bool{}
	byMAC := map[string]bool{}
	out, err := exec.Command("ip", "neigh", "show").Output()
	if err != nil {
		return byIP, byMAC
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		state := strings.ToUpper(fields[len(fields)-1])
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		byIP[fields[0]] = true
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "lladdr" {
				byMAC[strings.ToLower(fields[i+1])] = true
				break
			}
		}
	}
	return byIP, byMAC
}

func isClientInAliveMaps(byIP, byMAC map[string]bool, ip, mac string) bool {
	if ip == "" && mac == "" {
		return true
	}
	if mac != "" {
		return byMAC[strings.ToLower(mac)]
	}
	return byIP[ip]
}

// enforceHybridDevices applies whitelist bypasses (exempt/unmanaged) and explicit blocked device rules.
// Mode A per-device quotas are intentionally not enforced in Hybrid mode; all non-whitelisted devices authenticate via portal login.
func (s *Server) enforceHybridDevices(hosts []devices.ObservedHost) {
	s.enforceMu.Lock()
	defer s.enforceMu.Unlock()
	s.reconcileDevices(hosts)
	devs, err := s.Store.ListDevices()
	if err != nil {
		return
	}
	gCfg, err := s.Store.GetGlobalConfig()
	if err != nil {
		def := uci.DefaultConfig().Global
		gCfg = &def
	}
	activeRoutes := map[string]pbr.RouteSpec{}
	for i := range devs {
		d := &devs[i]
		if !d.Online || d.IP == "" {
			continue
		}
		switch d.Policy {
		case "exempt", "unmanaged":
			_ = tc.AllowClient(d.MAC, d.IP)
			s.removeLimitAll(d.IP)
			if d.Policy == "exempt" {
				outIf, ks := s.effectiveDeviceOutgoing(d.OutgoingIface, d.KillSwitch, gCfg)
				if outIf != "" {
					activeRoutes[d.IP] = pbr.RouteSpec{OutgoingIface: outIf, KillSwitch: ks, MAC: d.MAC}
				}
			}
		case "blocked":
			pbr.RemoveClientRoute(d.IP)
			s.removeLimitAll(d.IP)
			_ = tc.BlockClient(d.MAC, d.IP)
		}
	}
	if len(activeRoutes) > 0 {
		pbr.SyncAll(activeRoutes, s.getIfaces())
	}
}

func (s *Server) getIfaces() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.Ifaces...)
}

func (s *Server) effectiveOutgoing(userOut string, userKS bool) (string, bool) {
	if strings.TrimSpace(userOut) != "" {
		return strings.TrimSpace(userOut), userKS
	}
	s.mu.RLock()
	defOut, defKS := s.DefaultOutgoing, s.DefaultKillSwitch
	s.mu.RUnlock()
	return defOut, defKS
}

func (s *Server) reapplyActivePolicies() {
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	if mode == "quota_only" {
		s.enforceDevices(devices.DiscoverLive(s.getIfaces()))
		return
	}
	if mode == "hybrid" {
		s.enforceHybridDevices(devices.DiscoverLive(s.effectiveIfaces()))
	}
	users, err := s.Store.ListUsers()
	if err != nil {
		return
	}
	for i := range users {
		s.applyUserPolicy(&users[i])
	}
}

func (s *Server) effectiveDeviceOutgoing(devOut string, devKS bool, gCfg *db.GlobalConfig) (string, bool) {
	if strings.TrimSpace(devOut) != "" {
		return strings.TrimSpace(devOut), devKS
	}
	if gCfg != nil && strings.TrimSpace(gCfg.OutgoingIface) != "" {
		return strings.TrimSpace(gCfg.OutgoingIface), gCfg.KillSwitch
	}
	return s.effectiveOutgoing("", false)
}

func (s *Server) reconcileDevices(hosts []devices.ObservedHost) {
	now := time.Now()
	nowUTC := now.UTC().Format(time.RFC3339)

	gCfg, err := s.Store.GetGlobalConfig()
	if err != nil {
		def := uci.DefaultConfig().Global
		gCfg = &def
	}
	if gCfg.Period != "" && gCfg.Period != "unlimited" {
		needRoll := gCfg.PeriodResetAt == ""
		if !needRoll {
			if exp, err := time.Parse(time.RFC3339, gCfg.PeriodResetAt); err == nil && !now.Before(exp) {
				needRoll = true
			}
		}
		if needRoll {
			gCfg.PeriodResetAt = db.NextPeriodReset(gCfg.Period, now)
			_ = s.Store.UpdateGlobalConfig(gCfg)
			_ = s.Store.ResetAllGlobalDeviceUsage(gCfg.PeriodResetAt)
		}
	}

	rules, err := s.Store.ListDevices()
	if err != nil {
		return
	}
	matchedIDs := map[int64]bool{}
	for _, obs := range hosts {
		// Filter out rules already claimed by an earlier online host in this sweep.
		var unmatched []db.Device
		for _, r := range rules {
			if !matchedIDs[r.ID] {
				unmatched = append(unmatched, r)
			}
		}
		m := devices.MatchDevice(obs, unmatched)
		if m != nil {
			matchedIDs[m.ID] = true
			dirty := !m.Online
			if m.IP != "" && obs.IP != "" && m.IP != obs.IP {
				// Device changed IP (e.g. switched to static IP): clean stale IP rules while keeping cumulative usage.
				pbr.RemoveClientRoute(m.IP)
				s.removeLimitAll(m.IP)
				_ = tc.AllowClient(m.MAC, m.IP)
				m.LastNftIn = 0
				m.LastNftOut = 0
				dirty = true
			}
			if obs.MAC != "" && m.MAC != obs.MAC {
				m.MAC = obs.MAC
				dirty = true
			}
			if obs.IP != "" && m.IP != obs.IP {
				m.IP = obs.IP
				dirty = true
			}
			if obs.Hostname != "" && m.Hostname != obs.Hostname {
				m.Hostname = obs.Hostname
				dirty = true
			}
			if obs.ClientID != "" && m.ClientID != obs.ClientID {
				m.ClientID = obs.ClientID
				dirty = true
			}
			if obs.DUID != "" && m.DUID != obs.DUID {
				m.DUID = obs.DUID
				dirty = true
			}
			if obs.LeaseTime != "" && m.LeaseTime != obs.LeaseTime {
				m.LeaseTime = obs.LeaseTime
				dirty = true
			}
			if obs.IPv6Token != "" && m.IPv6Token != obs.IPv6Token {
				m.IPv6Token = obs.IPv6Token
				dirty = true
			}
			if obs.SetTag != "" && m.SetTag != obs.SetTag {
				m.SetTag = obs.SetTag
				dirty = true
			}
			if obs.MatchTag != "" && m.MatchTag != obs.MatchTag {
				m.MatchTag = obs.MatchTag
				dirty = true
			}
			if m.Model != obs.Model {
				m.Model = obs.Model
				dirty = true
			}
			if m.IsRandomizedMAC != obs.IsRandomizedMAC {
				m.IsRandomizedMAC = obs.IsRandomizedMAC
				dirty = true
			}
			if m.IsStaticIP != obs.IsStaticIP {
				m.IsStaticIP = obs.IsStaticIP
				dirty = true
			}
			m.Online = true
			if m.Name == "" {
				m.Name = bestHostName(obs)
				dirty = true
			}
			if m.Policy == "custom" && m.Period != "" && m.Period != "unlimited" {
				if m.PeriodResetAt == "" {
					m.PeriodResetAt = db.NextPeriodReset(m.Period, now)
					dirty = true
				} else if exp, err := time.Parse(time.RFC3339, m.PeriodResetAt); err == nil && !now.Before(exp) {
					m.BytesUsed = 0
					m.TrafficUsedMB = 0
					m.PeriodResetAt = db.NextPeriodReset(m.Period, now)
					dirty = true
				}
			}
			if dirty || isStaleRFC3339(m.LastSeen, now.UTC(), 60*time.Second) {
				m.LastSeen = nowUTC
				_ = s.Store.UpdateDeviceTelemetry(m)
			}
			continue
		}
		nd := db.Device{
			Name:            bestHostName(obs),
			MAC:             obs.MAC,
			IP:              obs.IP,
			Hostname:        obs.Hostname,
			ClientID:        obs.ClientID,
			DUID:            obs.DUID,
			LeaseTime:       obs.LeaseTime,
			IPv6Token:       obs.IPv6Token,
			SetTag:          obs.SetTag,
			MatchTag:        obs.MatchTag,
			Model:           obs.Model,
			IsRandomizedMAC: obs.IsRandomizedMAC,
			IsStaticIP:      obs.IsStaticIP,
			MatchMode:       "auto",
			Policy:          "global",
			Period:          gCfg.Period,
			PeriodResetAt:   gCfg.PeriodResetAt,
			Enabled:         true,
			Online:          true,
			LastSeen:        nowUTC,
		}
		if err := s.Store.CreateDevice(&nd); err == nil {
			rules = append(rules, nd)
			matchedIDs[nd.ID] = true
		}
	}

	s.mu.RLock()
	curMode := s.Mode
	s.mu.RUnlock()
	for i := range rules {
		if !matchedIDs[rules[i].ID] && rules[i].Online {
			rules[i].Online = false
			if rules[i].IP != "" {
				keepForSession := false
				if curMode != "quota_only" {
					if sess, sErr := s.Store.GetActiveSessionByClient(rules[i].IP, rules[i].MAC); sErr == nil && sess != nil {
						keepForSession = true
					}
				}
				if !keepForSession {
					pbr.RemoveClientRoute(rules[i].IP)
					s.removeLimitAll(rules[i].IP)
				}
			}
			_ = s.Store.UpdateDeviceTelemetry(&rules[i])
		}
	}
}

func (s *Server) enforceDevices(hosts []devices.ObservedHost) {
	s.enforceMu.Lock()
	defer s.enforceMu.Unlock()
	s.reconcileDevices(hosts)
	devs, err := s.Store.ListDevices()
	if err != nil {
		return
	}
	gCfg, err := s.Store.GetGlobalConfig()
	if err != nil {
		def := uci.DefaultConfig().Global
		gCfg = &def
	}
	activeRoutes := map[string]pbr.RouteSpec{}
	ifaces := s.getIfaces()
	dlBytes, ulBytes := tc.ReadAllClientBytes()

	for i := range devs {
		d := &devs[i]
		if !d.Online || d.IP == "" {
			continue
		}
		if d.Policy == "unmanaged" {
			pbr.RemoveClientRoute(d.IP)
			s.removeLimitAll(d.IP)
			tc.ClearClientRules(d.IP)
			continue
		}
		curIn := dlBytes[d.IP]
		curOut := ulBytes[d.IP]
		deltaIn := curIn - d.LastNftIn
		if deltaIn < 0 {
			deltaIn = curIn
		}
		deltaOut := curOut - d.LastNftOut
		if deltaOut < 0 {
			deltaOut = curOut
		}
		if deltaIn > 0 || deltaOut > 0 || curIn != d.LastNftIn || curOut != d.LastNftOut {
			if deltaIn > 0 || deltaOut > 0 {
				d.BytesUsed += deltaIn + deltaOut
				d.TrafficUsedMB = d.BytesUsed / (1024 * 1024)
			}
			d.LastNftIn = curIn
			d.LastNftOut = curOut
			_ = s.Store.UpdateDeviceTelemetry(d)
		}

		if d.Policy == "blocked" || !d.Enabled {
			pbr.RemoveClientRoute(d.IP)
			s.removeLimitAll(d.IP)
			_ = tc.BlockClient(d.MAC, d.IP)
			continue
		}
		if d.Policy == "exempt" {
			_ = tc.AllowClient(d.MAC, d.IP)
			s.removeLimitAll(d.IP)
			outIf, ks := s.effectiveDeviceOutgoing(d.OutgoingIface, d.KillSwitch, gCfg)
			if outIf != "" {
				activeRoutes[d.IP] = pbr.RouteSpec{OutgoingIface: outIf, KillSwitch: ks}
			} else {
				pbr.RemoveClientRoute(d.IP)
			}
			continue
		}

		var downKbps, upKbps int
		var limitMB int64
		if d.Policy == "custom" {
			downKbps, upKbps, limitMB = d.DownloadKbps, d.UploadKbps, d.TrafficLimitMB
		} else if gCfg.Enabled {
			downKbps, upKbps, limitMB = gCfg.DownloadKbps, gCfg.UploadKbps, gCfg.TrafficLimitMB
		}
		overQuota := limitMB > 0 && d.BytesUsed >= limitMB*1024*1024
		if overQuota {
			log.Printf("netpilot: blocking device name=%s ip=%s mac=%s policy=%s (used=%dMB limit=%dMB)",
				d.Name, d.IP, d.MAC, d.Policy, d.TrafficUsedMB, limitMB)
			pbr.RemoveClientRoute(d.IP)
			s.removeLimitAll(d.IP)
			_ = tc.BlockClient(d.MAC, d.IP)
			continue
		}
		_ = tc.AllowClient(d.MAC, d.IP)
		if downKbps > 0 || upKbps > 0 {
			s.applyLimitAll(d.IP, downKbps, upKbps)
		} else {
			s.removeLimitAll(d.IP)
		}
		outIf, ks := s.effectiveDeviceOutgoing(d.OutgoingIface, d.KillSwitch, gCfg)
		if outIf != "" {
			activeRoutes[d.IP] = pbr.RouteSpec{OutgoingIface: outIf, KillSwitch: ks}
		} else {
			pbr.RemoveClientRoute(d.IP)
		}
	}
	if len(activeRoutes) > 0 {
		pbr.SyncAll(activeRoutes, ifaces)
	}
}

func bestHostName(obs devices.ObservedHost) string {
	if obs.Hostname != "" {
		return obs.Hostname
	}
	if obs.Model != "" && obs.Model != "Generic Device" {
		return obs.Model
	}
	if obs.IP != "" {
		return obs.IP
	}
	return obs.MAC
}

func (s *Server) removeLimitAll(ip string) {
	for _, ifc := range s.getIfaces() {
		tc.RemoveLimit(ifc, ip)
	}
}

func (s *Server) applyUserPolicy(u *db.User) {
	ip := u.IP
	if ip == "" && u.MAC != "" {
		ip = lookupIPByMAC(u.MAC)
	}
	if ip == "" {
		return
	}
	if !u.Enabled {
		pbr.RemoveClientRoute(ip)
		_ = tc.BlockClient(u.MAC, ip)
		s.removeLimitAll(ip)
		return
	}
	_ = s.Store.UpsertSession(u.Username, u.MAC, ip)
	_ = tc.AllowClient(u.MAC, ip)
	s.applyLimitAll(ip, u.DownloadKbps, u.UploadKbps)
	outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
	if err := pbr.ApplyClientRoute(ip, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: policy pbr (%s -> %s): %v", ip, outIf, err)
	}
}

func lookupIPByMAC(mac string) string {
	out, err := exec.Command("ip", "neigh", "show").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(strings.ToLower(line), strings.ToLower(mac)) {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return ""
}

func (s *Server) syncRadius() {
	// FreeRADIUS server administration lives exclusively in the optional 'netpilot-radius-bridge' package.
	// NetPilot Core never modifies /etc/freeradius3 or restarts radiusd.
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type macCacheEntry struct {
	mac     string
	expires time.Time
}

var (
	macCacheMu sync.Mutex
	macCache   = map[string]macCacheEntry{}
)

func lookupMAC(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	now := time.Now()
	macCacheMu.Lock()
	if ent, ok := macCache[ip]; ok && now.Before(ent.expires) {
		macCacheMu.Unlock()
		return ent.mac
	}
	macCacheMu.Unlock()

	mac := ""
	out, err := exec.Command("ip", "neigh", "show", ip).Output()
	if err == nil {
		fields := strings.Fields(string(out))
		for i, f := range fields {
			if f == "lladdr" && i+1 < len(fields) {
				mac = fields[i+1]
				break
			}
		}
	}
	macCacheMu.Lock()
	if len(macCache) > 512 {
		for k, v := range macCache {
			if now.After(v.expires) {
				delete(macCache, k)
			}
		}
	}
	macCache[ip] = macCacheEntry{mac: mac, expires: now.Add(3 * time.Second)}
	macCacheMu.Unlock()
	return mac
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && isSameOriginHost(origin, r.Host) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-LuCI-Session")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
