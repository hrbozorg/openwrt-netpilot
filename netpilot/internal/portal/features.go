package portal

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/pbr"
	"netpilot/internal/radius"
	"netpilot/internal/tc"
	"netpilot/internal/uci"
)

func (s *Server) getPortalSettings() db.PortalSettings {
	ps, err := s.Store.GetPortalSettings()
	if err != nil || ps == nil {
		return db.DefaultPortalSettings()
	}
	return *ps
}

func (s *Server) effectiveIfaces() []string {
	s.mu.RLock()
	out := append([]string(nil), s.Ifaces...)
	s.mu.RUnlock()
	if zones, err := s.Store.ListZones(); err == nil {
		seen := map[string]bool{}
		for _, i := range out {
			seen[i] = true
		}
		for _, z := range zones {
			if !z.Enabled || z.Mode == "quota_only" {
				continue
			}
			for _, part := range strings.Split(z.Ifaces, ",") {
				p := strings.TrimSpace(part)
				if p != "" && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
	}
	return out
}

func (s *Server) handlePortalSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.getPortalSettings())
	case http.MethodPut, http.MethodPost:
		cur := s.getPortalSettings()
		prevLimitLAN := cur.LimitLANTraffic
		if err := json.NewDecoder(r.Body).Decode(&cur); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if cur.Lang == "fa" || cur.Lang == "ar" {
			if cur.Dir == "" {
				cur.Dir = "rtl"
			}
		}
		if err := s.Store.UpdatePortalSettings(&cur); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.syncLocalTrafficPolicy()
		if cur.LimitLANTraffic != prevLimitLAN {
			go s.reapplyActivePolicies()
		}
		s.syncOption114(r.Host)
		writeJSON(w, http.StatusOK, cur)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) syncLocalTrafficPolicy() {
	ps := s.getPortalSettings()
	tc.SyncLocalTrafficPolicy(s.effectiveIfaces(), tc.LocalTrafficPolicy{
		BlockLANAfterQuota:   ps.BlockLANAfterQuota,
		AllowSambaAfterQuota: ps.AllowSambaAfterQuota,
		AllowNFSAfterQuota:   ps.AllowNFSAfterQuota,
		CountLANTraffic:      ps.CountLANTraffic,
		LimitLANTraffic:      ps.LimitLANTraffic,
		LocalCIDRs:           tc.ParseCSVTokens(ps.LocalCIDRs),
		ProxyPorts:           tc.ParseValidPorts(ps.ProxyPorts),
	})
}

func (s *Server) localPortalIP(clientIPStr string) string {
	cip := net.ParseIP(strings.TrimSpace(clientIPStr))
	var fallback string
	for _, name := range s.effectiveIfaces() {
		ifc, err := net.InterfaceByName(strings.TrimSpace(name))
		if err != nil {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() {
				continue
			}
			if fallback == "" {
				fallback = ip4.String()
			}
			if cip != nil && ipNet.Contains(cip) {
				return ip4.String()
			}
		}
	}
	return fallback
}

func (s *Server) portalRedirectURL(r *http.Request) string {
	s.mu.RLock()
	httpPort := s.ListenPort
	s.mu.RUnlock()
	if httpPort == "" {
		httpPort = "8085"
	}
	host := s.localPortalIP(clientIP(r))
	if host == "" {
		rh := r.Host
		if h, _, err := net.SplitHostPort(rh); err == nil && h != "" {
			rh = h
		}
		if net.ParseIP(rh) != nil {
			host = rh
		} else {
			host = "192.168.1.1"
		}
	}
	return fmt.Sprintf("http://%s:%s/portal", host, httpPort)
}

func setNoCacheProbeHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
	w.Header().Set("Connection", "close")
}

func (s *Server) syncOption114(reqHost string) {
	ps := s.getPortalSettings()
	s.mu.RLock()
	mode := s.Mode
	httpPort := s.ListenPort
	tlsPort := s.TLSListenPort
	s.mu.RUnlock()
	enabled := ps.Option114Enabled && mode != "quota_only"
	if !enabled {
		_ = uci.SyncDHCPCaptiveOption114("", false)
		return
	}
	host := reqHost
	if h, _, err := net.SplitHostPort(reqHost); err == nil && h != "" {
		host = h
	}
	if host == "" || host == "127.0.0.1" || net.ParseIP(host) == nil {
		if lanIP := s.localPortalIP(""); lanIP != "" {
			host = lanIP
		} else {
			host = "192.168.1.1"
		}
	}
	apiURL := fmt.Sprintf("http://%s:%s/captive-api", host, httpPort)
	if s.Certs.Status().Present && tlsPort != "" {
		apiURL = fmt.Sprintf("https://%s:%s/captive-api", host, tlsPort)
	}
	_ = uci.SyncDHCPCaptiveOption114(apiURL, true)
}

// --- RFC 8908 Captive Portal API & Standard OS Probes ---

func (s *Server) handleCaptiveAPI(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	mode := s.Mode
	httpPort := s.ListenPort
	tlsPort := s.TLSListenPort
	s.mu.RUnlock()

	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	scheme := "http"
	port := httpPort
	if r.TLS != nil && tlsPort != "" {
		scheme = "https"
		port = tlsPort
	}
	portalURL := fmt.Sprintf("%s://%s:%s/portal", scheme, host, port)

	ip := clientIP(r)
	mac := lookupMAC(ip)
	captive := mode != "quota_only"
	resp := map[string]any{
		"captive":            captive,
		"user-portal-url":    portalURL,
		"can-extend-session": false,
	}
	if mode == "quota_only" {
		resp["captive"] = false
	} else if mode == "hybrid" && s.isHybridBypassClient(ip, mac) {
		resp["captive"] = false
	} else if sess, err := s.Store.GetActiveSessionByClient(ip, mac); err == nil && sess != nil {
		resp["captive"] = false
		if u, uErr := s.Store.GetUserByUsername(sess.Username); uErr == nil {
			if u.ExpiresAt != "" {
				if exp, pErr := time.Parse(time.RFC3339, u.ExpiresAt); pErr == nil {
					sec := int64(time.Until(exp).Seconds())
					if sec < 0 {
						sec = 0
					}
					resp["seconds-remaining"] = sec
				}
			}
			if u.TrafficLimitMB > 0 {
				rem := (u.TrafficLimitMB - u.TrafficUsedMB) * 1024 * 1024
				if rem < 0 {
					rem = 0
				}
				resp["bytes-remaining"] = rem
			}
		}
	}
	w.Header().Set("Content-Type", "application/captive+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) isHybridBypassClient(ip, mac string) bool {
	devs, err := s.Store.ListDevices()
	if err != nil {
		return false
	}
	macL := strings.ToLower(strings.TrimSpace(mac))
	for _, d := range devs {
		if d.Policy != "exempt" && d.Policy != "unmanaged" {
			continue
		}
		if (macL != "" && strings.EqualFold(d.MAC, macL)) || (ip != "" && d.IP == ip) {
			return true
		}
	}
	return false
}

func (s *Server) handleCaptiveProbe(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	ip := clientIP(r)
	mac := lookupMAC(ip)

	authed := mode == "quota_only" || (mode == "hybrid" && s.isHybridBypassClient(ip, mac))
	if !authed {
		if sess, err := s.Store.GetActiveSessionByClient(ip, mac); err == nil && sess != nil {
			authed = true
		} else if s.tryAutoMACCookie(ip, mac) {
			authed = true
		}
	}
	setNoCacheProbeHeaders(w)
	if authed {
		switch r.URL.Path {
		case "/generate_204", "/gen_204":
			w.WriteHeader(http.StatusNoContent)
			return
		case "/hotspot-detect.html", "/library/test/success.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"))
			return
		case "/connecttest.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Microsoft Connect Test"))
			return
		case "/ncsi.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("Microsoft NCSI"))
			return
		case "/success.txt", "/canonical.html", "/check_network_status.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("success\n"))
			return
		}
	}
	// Return 302 Found pointing directly to the router LAN IP & portal port so Windows NCSI,
	// Android, iOS/macOS, and Firefox reliably detect the captive portal and auto-open it.
	target := s.portalRedirectURL(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta http-equiv="refresh" content="0;url=%s"><title>Captive Portal</title></head><body><a href="%s">Sign in to network</a></body></html>`, target, target)
}

func (s *Server) tryAutoMACCookie(ip, mac string) bool {
	if mac == "" {
		return false
	}
	ps := s.getPortalSettings()
	if !ps.MACCookieEnabled {
		return false
	}
	mc, err := s.Store.GetValidMACCookie(mac)
	if err != nil || mc == nil {
		return false
	}
	u, err := s.Store.GetUserByUsername(mc.Username)
	if err != nil || !u.Enabled || u.PendingApproval {
		return false
	}
	if u.ExpiresAt != "" {
		if exp, pErr := time.Parse(time.RFC3339, u.ExpiresAt); pErr == nil && time.Now().UTC().After(exp) {
			return false
		}
	}
	if u.TrafficLimitMB > 0 && u.TrafficUsedMB >= u.TrafficLimitMB {
		return false
	}
	saved, sErr := s.Store.UpsertSessionMeta(db.Session{Username: u.Username, MAC: mac, IP: ip, AuthSource: "local"})
	if sErr != nil {
		log.Printf("netpilot: mac-cookie session persist failed (%s): %v", u.Username, sErr)
		return false
	}
	_ = tc.AllowClient(mac, ip)
	s.applyLimitAll(ip, u.DownloadKbps, u.UploadKbps)
	outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
	_ = pbr.ApplyClientRouteWithMAC(ip, mac, outIf, ks, s.getIfaces())
	if ps.RadiusAccounting {
		s.sendRadiusAccounting("Start", u.Username, saved.EffectiveAcctSessionID(), ip, mac, 0, 0, 0)
	}
	return true
}

func (s *Server) getRadiusSecret() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.RadiusSecret
}

func (s *Server) safePostLoginRedirect(r *http.Request) string {
	if next := safeRedirectURL(r.FormValue("next")); next != "" {
		return next
	}
	ps := s.getPortalSettings()
	if redir := safeRedirectURL(ps.RedirectURL); redir != "" {
		return redir
	}
	return "/portal/status?ok=Connected"
}

func safeRedirectURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

// --- Active Session Disconnect ---

func (s *Server) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/sessions/")
	trimmed = strings.TrimSuffix(trimmed, "/disconnect")
	id, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid session id"})
		return
	}
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	sess, err := s.Store.GetSessionByID(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session not found"})
		return
	}
	s.disconnectSessionWithCause(sess, true, radius.CauseAdminReset)
	writeJSON(w, http.StatusOK, map[string]any{"disconnected": id})
}

func (s *Server) disconnectSession(sess *db.Session, clearCookie bool) {
	s.disconnectSessionWithCause(sess, clearCookie, radius.CauseAdminReset)
}

func (s *Server) disconnectSessionWithCause(sess *db.Session, clearCookie bool, cause uint32) {
	if err := s.disconnectSessionWithCauseErr(sess, clearCookie, cause); err != nil {
		log.Printf("netpilot: disconnect session error (id=%d): %v", sess.ID, err)
	}
}

func (s *Server) disconnectSessionWithCauseErr(sess *db.Session, clearCookie bool, cause uint32) error {
	if sess == nil {
		return nil
	}
	var pending *db.PendingAccountingStop
	if s.shouldEmitRadiusStop(*sess) {
		if sess.PendingStop != nil {
			pending = sess.PendingStop
		} else {
			dur := 0
			if st, err := time.Parse(time.RFC3339, sess.StartedAt); err == nil {
				dur = int(time.Since(st).Seconds())
				if dur < 0 {
					dur = 0
				}
			}
			pending = &db.PendingAccountingStop{
				EventID:        stopEventID(*sess),
				Cause:          cause,
				SessionTimeSec: dur,
				BytesIn:        sess.BytesIn,
				BytesOut:       sess.BytesOut,
				RequestedAt:    time.Now().UTC().Format(time.RFC3339),
			}
		}
		// 1. Persist durable Stop intent BEFORE deactivation or tearing down rules.
		if err := s.Store.SetSessionPendingStop(sess.ID, pending); err != nil {
			return fmt.Errorf("persist PendingStop for session %d: %w", sess.ID, err)
		}
		// Re-read in case a concurrent disconnect already stored an earlier PendingStop intent.
		if existing, err := s.Store.ListPendingStopSessions(); err == nil {
			for i := range existing {
				if existing[i].ID == sess.ID && existing[i].PendingStop != nil {
					pending = existing[i].PendingStop
					break
				}
			}
		}
	}

	// 2. Deactivate session BEFORE emitting Stop (prevents Stop for a still-active session on deactivate failure).
	if err := s.Store.DeactivateSession(sess.ID); err != nil {
		return fmt.Errorf("deactivate session %d: %w", sess.ID, err)
	}

	// 3. Remove live kernel enforcement state.
	if sess.IP != "" {
		pbr.RemoveClientRoute(sess.IP)
		s.removeLimitAll(sess.IP)
	}
	if sess.MAC != "" {
		tc.RemoveAllowedMAC(sess.MAC)
		if clearCookie {
			_ = s.Store.DeleteMACCookie(sess.MAC)
		}
	}

	// 4. Durably enqueue Stop into the Accounting Outbox, clearing PendingStop ONLY on success.
	if pending != nil {
		if err := s.enqueueDurableStop(*sess, pending); err != nil {
			s.recordEvent("error", "radius", fmt.Sprintf("Accounting-Stop retained in PendingStop (sid=%s): %v", sess.EffectiveAcctSessionID(), err))
			return err
		}
		if err := s.Store.SetSessionPendingStop(sess.ID, nil); err != nil {
			log.Printf("netpilot radius acct: clear PendingStop sid=%s failed (idempotent retry safe): %v", sess.EffectiveAcctSessionID(), err)
		}
		if ob := s.ensureOutbox(); ob != nil {
			go func() {
				if _, _, err := ob.ProcessDue(s.radiusClientConfig(), 16); err != nil {
					log.Printf("netpilot radius outbox: flush error: %v", err)
				}
			}()
		}
	}
	return nil
}

func (s *Server) handleRadiusDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username  string `json:"username"`
		SessionID string `json:"session_id"`
		IP        string `json:"ip"`
		MAC       string `json:"mac"`
		Addr      string `json:"addr"`
		Secret    string `json:"secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	coaReq := radius.CoARequest{
		Username:  strings.TrimSpace(req.Username),
		SessionID: strings.TrimSpace(req.SessionID),
		IP:        strings.TrimSpace(req.IP),
		MAC:       strings.TrimSpace(req.MAC),
	}
	s.mu.RLock()
	target := strings.TrimSpace(req.Addr)
	if target == "" {
		target = strings.TrimSpace(s.RadiusCoAListen)
	}
	secret := req.Secret
	if secret == "" {
		secret = s.RadiusSecret
	}
	allowNoMA := !s.RadiusRequireMsgAuth
	s.mu.RUnlock()

	if target == "" {
		// Fall back strictly to local disconnect when no CoA listener address is configured.
		sess, res := s.matchCoASessionStrict(coaReq)
		if !res.OK {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": res.ReplyMessage})
			return
		}
		if err := s.disconnectSessionWithCauseErr(sess, true, radius.CauseAdminReset); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"output": "disconnected locally"})
		return
	}

	ack, out, err := radius.SendDisconnectPacketWithOpts(target, secret, coaReq.Username, coaReq.SessionID, coaReq.IP, coaReq.MAC, 2*time.Second, allowNoMA)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "output": out})
		return
	}
	if !ack {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": out, "output": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"output": out})
}

// --- Walled Garden ---

func (s *Server) handleWalledGarden(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Store.ListWalledGarden()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []db.WalledGardenEntry{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var wg db.WalledGardenEntry
		if err := json.NewDecoder(r.Body).Decode(&wg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		wg.Entry = strings.TrimSpace(wg.Entry)
		if wg.Entry == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "entry is required"})
			return
		}
		if wg.Kind == "" {
			wg.Kind = inferWGKind(wg.Entry)
		}
		if wg.Kind == "mac" {
			wg.Entry = strings.ToLower(wg.Entry)
		}
		wg.Enabled = true
		if err := s.Store.CreateWalledGarden(&wg); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		go s.syncWalledGardenFirewall()
		writeJSON(w, http.StatusCreated, wg)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleWalledGardenByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/walled-garden/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.Store.SetWalledGardenEnabled(id, req.Enabled); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		go s.syncWalledGardenFirewall()
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": req.Enabled})
	case http.MethodDelete:
		if err := s.Store.DeleteWalledGarden(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		go s.syncWalledGardenFirewall()
		writeJSON(w, http.StatusOK, map[string]string{"deleted": idStr})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func inferWGKind(entry string) string {
	if _, err := net.ParseMAC(entry); err == nil {
		return "mac"
	}
	if _, _, err := net.ParseCIDR(entry); err == nil {
		return "ip"
	}
	if net.ParseIP(entry) != nil {
		return "ip"
	}
	return "domain"
}

func (s *Server) syncWalledGardenFirewall() {
	s.cleanupMu.RLock()
	defer s.cleanupMu.RUnlock()
	if s.isDisabled() {
		return
	}
	entries, err := s.Store.ListWalledGarden()
	if err != nil {
		return
	}
	var macs, ips4, ips6 []string
	seen := map[string]bool{}
	add := func(list *[]string, v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			*list = append(*list, v)
		}
	}
	for _, e := range entries {
		if !e.Enabled {
			continue
		}
		switch e.Kind {
		case "mac":
			if _, err := net.ParseMAC(e.Entry); err == nil {
				add(&macs, strings.ToLower(e.Entry))
			}
		case "ip":
			if ip, ipNet, err := net.ParseCIDR(e.Entry); err == nil {
				if ip.To4() != nil {
					add(&ips4, ipNet.String())
				} else {
					add(&ips6, ipNet.String())
				}
			} else if ip := net.ParseIP(e.Entry); ip != nil {
				if ip.To4() != nil {
					add(&ips4, ip.String())
				} else {
					add(&ips6, ip.String())
				}
			}
		case "domain":
			host := strings.TrimPrefix(strings.TrimSpace(e.Entry), "*.")
			if resolved, err := net.LookupIP(host); err == nil {
				for _, ip := range resolved {
					if ip.To4() != nil {
						add(&ips4, ip.String())
					} else {
						add(&ips6, ip.String())
					}
				}
			}
		}
	}
	tc.SyncWalledGarden(macs, ips4, ips6)
}

// --- Profiles ---

func (s *Server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Store.ListProfiles()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []db.Profile{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var p db.Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile name is required"})
			return
		}
		if err := s.Store.CreateProfile(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, p)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleProfileByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/profiles/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var p db.Profile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		p.ID = id
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "profile name is required"})
			return
		}
		if err := s.Store.UpdateProfile(&p); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		if err := s.Store.DeleteProfile(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": idStr})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- Vouchers ---

func (s *Server) handleVouchers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	list, err := s.Store.ListVouchers()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if list == nil {
		list = []db.Voucher{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleVouchersGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Count          int    `json:"count"`
		Prefix         string `json:"prefix"`
		BatchLabel     string `json:"batch_label"`
		ProfileID      int64  `json:"profile_id"`
		DownloadKbps   int    `json:"download_kbps"`
		UploadKbps     int    `json:"upload_kbps"`
		TrafficLimitMB int64  `json:"traffic_limit_mb"`
		ExpireType     string `json:"expire_type"`
		ExpireValue    int    `json:"expire_value"`
		SharedUsers    int    `json:"shared_users"`
		OutgoingIface  string `json:"outgoing_iface"`
		KillSwitch     bool   `json:"kill_switch"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.Count <= 0 {
		req.Count = 5
	}
	if req.Count > 200 {
		req.Count = 200
	}
	if req.ProfileID > 0 {
		if prof, err := s.Store.GetProfileByID(req.ProfileID); err == nil {
			req.DownloadKbps = prof.DownloadKbps
			req.UploadKbps = prof.UploadKbps
			req.TrafficLimitMB = prof.TrafficLimitMB
			req.ExpireType = prof.ExpireType
			req.ExpireValue = prof.ExpireValue
			req.SharedUsers = prof.SharedUsers
			req.OutgoingIface = prof.OutgoingIface
			req.KillSwitch = prof.KillSwitch
		}
	}
	if req.ExpireType == "" {
		req.ExpireType = "day"
	}
	if req.ExpireValue <= 0 && req.ExpireType != "unlimited" {
		req.ExpireValue = 1
	}
	var created []db.Voucher
	for i := 0; i < req.Count; i++ {
		v := db.Voucher{
			Code:           db.GenerateVoucherCode(req.Prefix),
			ProfileID:      req.ProfileID,
			DownloadKbps:   req.DownloadKbps,
			UploadKbps:     req.UploadKbps,
			TrafficLimitMB: req.TrafficLimitMB,
			ExpireType:     req.ExpireType,
			ExpireValue:    req.ExpireValue,
			SharedUsers:    req.SharedUsers,
			OutgoingIface:  req.OutgoingIface,
			KillSwitch:     req.KillSwitch,
			Status:         "unused",
			BatchLabel:     strings.TrimSpace(req.BatchLabel),
		}
		if err := s.Store.CreateVoucher(&v); err == nil {
			created = append(created, v)
		}
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleVouchersExportCSV(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListVouchers()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netpilot-vouchers.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"code", "status", "batch", "download_kbps", "upload_kbps", "traffic_limit_mb", "expire_type", "expire_value", "shared_users", "expires_at"})
	for _, v := range list {
		_ = cw.Write([]string{
			v.Code, v.Status, v.BatchLabel,
			strconv.Itoa(v.DownloadKbps), strconv.Itoa(v.UploadKbps),
			strconv.FormatInt(v.TrafficLimitMB, 10),
			v.ExpireType, strconv.Itoa(v.ExpireValue), strconv.Itoa(v.SharedUsers),
			v.ExpiresAt,
		})
	}
	cw.Flush()
}

func (s *Server) handleVoucherByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/vouchers/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if err := s.Store.DeleteVoucher(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": idStr})
}

func (s *Server) handlePortalVoucher(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/portal", http.StatusSeeOther)
		return
	}
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	if mode == "quota_only" {
		s.renderPortalError(w, http.StatusForbidden, "Captive portal is disabled in quota-only mode.")
		return
	}
	ps := s.getPortalSettings()
	if ps.TOSEnabled && r.FormValue("tos") != "on" && r.FormValue("tos") != "1" {
		http.Redirect(w, r, "/portal?err=Please+accept+the+terms+of+service", http.StatusSeeOther)
		return
	}
	code := strings.ToUpper(strings.TrimSpace(r.FormValue("code")))
	v, err := s.Store.GetVoucherByCode(code)
	if err != nil || v.Status == "disabled" || v.Status == "expired" || v.Status == "exhausted" {
		http.Redirect(w, r, "/portal?err=Invalid+or+expired+voucher+code", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	mac := lookupMAC(ip)
	if v.Status == "unused" {
		v.Status = "active"
		v.UsedByMAC = mac
		v.ActivatedAt = time.Now().UTC().Format(time.RFC3339)
		if v.ExpireType != "" && v.ExpireType != "unlimited" {
			v.ExpiresAt = db.ComputeExpiresAt(v.ExpireType, v.ExpireValue, "gregorian", "")
		}
		_ = s.Store.UpdateVoucher(v)
	}
	if v.ExpiresAt != "" {
		if exp, pErr := time.Parse(time.RFC3339, v.ExpiresAt); pErr == nil && time.Now().UTC().After(exp) {
			v.Status = "expired"
			_ = s.Store.UpdateVoucher(v)
			http.Redirect(w, r, "/portal?err=Voucher+has+expired", http.StatusSeeOther)
			return
		}
	}
	uname := "voucher-" + strings.ToLower(strings.ReplaceAll(v.Code, "-", ""))
	u, uErr := s.Store.GetUserByUsername(uname)
	if uErr != nil {
		u = &db.User{
			Username:       uname,
			Password:       v.Code,
			UploadKbps:     v.UploadKbps,
			DownloadKbps:   v.DownloadKbps,
			TrafficLimitMB: v.TrafficLimitMB,
			ExpireType:     v.ExpireType,
			ExpireValue:    v.ExpireValue,
			ExpiresAt:      v.ExpiresAt,
			SharedUsers:    v.SharedUsers,
			OutgoingIface:  v.OutgoingIface,
			KillSwitch:     v.KillSwitch,
			Enabled:        true,
		}
		_ = s.Store.CreateUser(u)
	}
	if u.SharedUsers > 0 {
		if cnt, cErr := s.Store.CountActiveSessionsByUsername(u.Username, mac, ip); cErr == nil && cnt >= u.SharedUsers {
			http.Redirect(w, r, "/portal?err=Maximum+simultaneous+devices+reached+for+this+voucher", http.StatusSeeOther)
			return
		}
	}
	if u.TrafficLimitMB > 0 && u.TrafficUsedMB >= u.TrafficLimitMB {
		v.Status = "exhausted"
		_ = s.Store.UpdateVoucher(v)
		http.Redirect(w, r, "/portal?err=Voucher+quota+exhausted", http.StatusSeeOther)
		return
	}
	saved, sErr := s.Store.UpsertSessionMeta(db.Session{Username: u.Username, MAC: mac, IP: ip, AuthSource: "voucher"})
	if sErr != nil {
		log.Printf("netpilot: voucher session persist failed (%s): %v", u.Username, sErr)
		http.Redirect(w, r, "/portal?err=Failed+to+save+session", http.StatusSeeOther)
		return
	}
	if ps.MACCookieEnabled && mac != "" && ps.MACCookieTimeoutMin > 0 {
		_ = s.Store.UpsertMACCookie(mac, u.Username, ps.MACCookieTimeoutMin)
	}
	_ = tc.AllowClient(mac, ip)
	s.applyLimitAll(ip, u.DownloadKbps, u.UploadKbps)
	outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
	if err := pbr.ApplyClientRouteWithMAC(ip, mac, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: voucher pbr (%s -> %s): %v", ip, outIf, err)
	}
	if ps.RadiusAccounting {
		s.sendRadiusAccounting("Start", u.Username, saved.EffectiveAcctSessionID(), ip, mac, 0, 0, 0)
	}
	http.Redirect(w, r, s.safePostLoginRedirect(r), http.StatusSeeOther)
}

// --- Zones ---

func (s *Server) handleZones(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Store.ListZones()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if list == nil {
			list = []db.Zone{}
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodPost:
		var z db.Zone
		if err := json.NewDecoder(r.Body).Decode(&z); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		z.Name = strings.TrimSpace(z.Name)
		z.Ifaces = strings.TrimSpace(z.Ifaces)
		if z.Name == "" || z.Ifaces == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "zone name and interfaces are required"})
			return
		}
		z.Enabled = true
		if err := s.Store.CreateZone(&z); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.syncPortalFirewall()
		writeJSON(w, http.StatusCreated, z)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleZoneByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/api/zones/")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var z db.Zone
		if err := json.NewDecoder(r.Body).Decode(&z); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		z.ID = id
		if err := s.Store.UpdateZone(&z); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.syncPortalFirewall()
		writeJSON(w, http.StatusOK, z)
	case http.MethodDelete:
		if err := s.Store.DeleteZone(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.syncPortalFirewall()
		writeJSON(w, http.StatusOK, map[string]string{"deleted": idStr})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// --- Reboot / Startup Restoration & Keepalive ---

func (s *Server) restoreActiveSessions() {
	s.reconcilePendingStops()
	s.mu.RLock()
	mode := s.Mode
	s.mu.RUnlock()
	if mode == "quota_only" {
		return
	}
	sessions, err := s.Store.ListActiveSessions()
	if err != nil {
		return
	}
	for _, sess := range sessions {
		// Recover any interrupted in-flight CoA update cleanly (roll back to last committed policy).
		if sess.PendingCoA != nil {
			log.Printf("netpilot: clearing interrupted PendingCoA on session id=%d (restoring committed policy %d/%d kbps)", sess.ID, sess.DownloadKbps, sess.UploadKbps)
			_ = s.Store.SetSessionPendingCoA(sess.ID, nil)
			sess.PendingCoA = nil
		}
		if sess.AuthSource == "radius" {
			if sess.SessionTimeoutSec > 0 {
				if st, pErr := time.Parse(time.RFC3339, sess.StartedAt); pErr == nil && time.Since(st) >= time.Duration(sess.SessionTimeoutSec)*time.Second {
					s.disconnectSessionWithCause(&sess, true, radius.CauseSessionTimeout)
					continue
				}
			}
			if sess.TrafficLimitBytes > 0 && (sess.BytesIn+sess.BytesOut) >= sess.TrafficLimitBytes {
				s.disconnectSessionWithCause(&sess, true, radius.CauseSessionTimeout)
				continue
			}
			_ = tc.AllowClient(sess.MAC, sess.IP)
			s.applyLimitAll(sess.IP, sess.DownloadKbps, sess.UploadKbps)
			outIf, ks := s.effectiveOutgoing(sess.OutgoingIface, sess.KillSwitch)
			if outIf != "" && sess.IP != "" {
				_ = pbr.ApplyClientRouteWithMAC(sess.IP, sess.MAC, outIf, ks, s.getIfaces())
			}
			continue
		}
		u, err := s.Store.GetUserByUsername(sess.Username)
		if err != nil || !u.Enabled || u.PendingApproval {
			s.disconnectSessionWithCause(&sess, false, radius.CauseAdminReset)
			continue
		}
		if u.ExpiresAt != "" {
			if exp, pErr := time.Parse(time.RFC3339, u.ExpiresAt); pErr == nil && time.Now().UTC().After(exp) {
				s.disconnectSessionWithCause(&sess, true, radius.CauseSessionTimeout)
				continue
			}
		}
		if u.TrafficLimitMB > 0 && u.TrafficUsedMB >= u.TrafficLimitMB {
			s.disconnectSessionWithCause(&sess, true, radius.CauseSessionTimeout)
			continue
		}
		_ = tc.AllowClient(sess.MAC, sess.IP)
		s.applyLimitAll(sess.IP, u.DownloadKbps, u.UploadKbps)
		outIf, ks := s.effectiveOutgoing(u.OutgoingIface, u.KillSwitch)
		if outIf != "" && sess.IP != "" {
			_ = pbr.ApplyClientRouteWithMAC(sess.IP, sess.MAC, outIf, ks, s.getIfaces())
		}
	}
}

func isHostAlive(ip, mac string) bool {
	if ip == "" && mac == "" {
		return true
	}
	args := []string{"neigh", "show"}
	if ip != "" {
		args = append(args, ip)
	}
	out, err := exec.Command("ip", args...).Output()
	if err != nil {
		return true
	}
	low := strings.ToLower(string(out))
	if strings.TrimSpace(low) == "" {
		return false
	}
	if mac != "" && !strings.Contains(low, strings.ToLower(mac)) {
		return false
	}
	if strings.Contains(low, "failed") || strings.Contains(low, "incomplete") {
		return false
	}
	return true
}
