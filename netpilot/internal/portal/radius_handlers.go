package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/pbr"
	"netpilot/internal/radius"
	"netpilot/internal/tc"
	"netpilot/internal/uci"
)

func (s *Server) getRadiusMode() string {
	s.mu.RLock()
	m := s.RadiusMode
	s.mu.RUnlock()
	return uci.NormalizeRadiusMode(m)
}

func (s *Server) radiusClientConfig() radius.ClientConfig {
	s.mu.RLock()
	cfg := radius.ClientConfig{
		Server:                 s.RadiusServer,
		AcctServer:             s.RadiusAcctServer,
		AuthPort:               s.RadiusAuthPort,
		AcctPort:               s.RadiusAcctPort,
		NASID:                  s.RadiusNASID,
		NASIP:                  s.RadiusNASIP,
		Secret:                 s.RadiusSecret,
		AllowInsecureNoMsgAuth: !s.RadiusRequireMsgAuth,
		Timeout:                2 * time.Second,
		Retries:                2,
	}
	s.mu.RUnlock()
	return cfg
}

func (s *Server) ensureOutbox() *radius.AccountingOutbox {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Outbox != nil {
		return s.Outbox
	}
	dir := ""
	if s.Store != nil {
		dir = s.Store.Dir()
	}
	ob, err := radius.NewAccountingOutbox(dir, radius.DefaultOutboxMaxEvents)
	if err != nil {
		log.Printf("netpilot radius outbox: init error (%s): %v", dir, err)
		return nil
	}
	s.Outbox = ob
	return ob
}

func (s *Server) parseCoAClientAllowlist() []string {
	s.mu.RLock()
	raw := s.RadiusCoAClients
	srv := strings.TrimSpace(s.RadiusServer)
	acctSrv := strings.TrimSpace(s.RadiusAcctServer)
	s.mu.RUnlock()

	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	// Always trust explicit allowlist when configured.
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		add(tok)
	}
	if len(out) > 0 {
		return out
	}
	// Otherwise allow loopback + configured RADIUS server hosts only (never untrusted WAN sources).
	add("127.0.0.1/8")
	add("::1/128")
	add(srv)
	add(acctSrv)
	return out
}

func (s *Server) activateExternalRADIUSSession(w http.ResponseWriter, r *http.Request, ps db.PortalSettings, username, ip, mac string, rep radius.AuthReply, redirectOverride string) {
	cfg := s.radiusClientConfig()
	nasIP, _ := cfg.EffectiveNASIP(true)
	sessMeta := db.Session{
		Username:           username,
		MAC:                mac,
		IP:                 ip,
		AuthSource:         "radius",
		NASIdentifier:      cfg.NASID,
		NASIPAddress:       nasIP,
		DownloadKbps:       rep.DownloadKbps,
		UploadKbps:         rep.UploadKbps,
		TrafficLimitBytes:  rep.TrafficLimitBytes,
		SessionTimeoutSec:  rep.SessionTimeoutSec,
		IdleTimeoutSec:     rep.IdleTimeoutSec,
		InterimIntervalSec: rep.InterimIntervalSec,
		OutgoingIface:      rep.FilterID,
	}
	saved, err := s.Store.UpsertSessionMeta(sessMeta)
	if err != nil {
		log.Printf("netpilot: radius login session persist failed (%s): %v", username, err)
		s.renderPortalError(w, http.StatusInternalServerError, "Failed to persist active session.")
		return
	}
	if ps.MACCookieEnabled && mac != "" && ps.MACCookieTimeoutMin > 0 {
		_ = s.Store.UpsertMACCookie(mac, username, ps.MACCookieTimeoutMin)
	}
	if err := tc.AllowClient(mac, ip); err != nil {
		log.Printf("netpilot: radius login allow failed (%s): %v", ip, err)
	}
	if err := s.applyLimitAllErr(ip, rep.DownloadKbps, rep.UploadKbps); err != nil {
		log.Printf("netpilot: radius login tc limit failed (%s): %v", ip, err)
	}
	outIf, ks := s.effectiveOutgoing(rep.FilterID, false)
	if err := pbr.ApplyClientRouteWithMAC(ip, mac, outIf, ks, s.getIfaces()); err != nil {
		log.Printf("netpilot: radius login pbr (%s -> %s): %v", ip, outIf, err)
	}
	s.sendRadiusAccounting("Start", username, saved.EffectiveAcctSessionID(), ip, mac, 0, 0, 0)
	s.recordEvent("info", "radius", fmt.Sprintf("RADIUS login user=%s sid=%s ip=%s down=%dkbps up=%dkbps out=%s", username, saved.EffectiveAcctSessionID(), ip, rep.DownloadKbps, rep.UploadKbps, outIf))
	dest := redirectOverride
	if dest == "" {
		dest = s.safePostLoginRedirect(r)
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Server) authenticateRADIUS(username, password, ip, mac string) (radius.AuthReply, error) {
	return s.authenticateRADIUSState(username, password, ip, mac, nil)
}

func (s *Server) authenticateRADIUSState(username, password, ip, mac string, state []byte) (radius.AuthReply, error) {
	cfg := s.radiusClientConfig()
	if len(state) > 0 && s.RadiusChallengeFn != nil {
		return s.RadiusChallengeFn(cfg, username, password, ip, mac, state)
	}
	if len(state) == 0 && s.RadiusClientFn != nil {
		return s.RadiusClientFn(cfg, username, password, ip, mac)
	}
	return radius.AuthenticateWithState(cfg, username, password, ip, mac, state)
}

func (s *Server) sendRadiusAccounting(statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int) {
	s.sendRadiusAccountingWithCause(statusType, username, sessionID, ip, mac, bytesIn, bytesOut, sessionTimeSec, 0)
}

// sendRadiusAccountingWithCause durably enqueues the event into the persistent Accounting Outbox
// BEFORE attempting network delivery. Failed packets remain persisted and are retried with
// bounded exponential backoff across ticks and restarts.
func (s *Server) sendRadiusAccountingWithCause(statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int, cause uint32) {
	cfg := s.radiusClientConfig()
	ob := s.ensureOutbox()
	nasIP, ipErr := cfg.EffectiveNASIP(true)
	if ipErr != nil {
		log.Printf("netpilot radius acct: %v", ipErr)
	}
	ev := radius.AccountingEvent{
		StatusType:     statusType,
		Username:       username,
		SessionID:      sessionID,
		IP:             ip,
		MAC:            mac,
		NASID:          cfg.NASID,
		NASIP:          nasIP,
		BytesIn:        bytesIn,
		BytesOut:       bytesOut,
		SessionTimeSec: sessionTimeSec,
		TermCause:      cause,
		EventTime:      time.Now().UTC().Unix(),
	}
	if ob == nil {
		log.Printf("netpilot radius acct: outbox unavailable, attempting direct send for %s session=%s", statusType, sessionID)
		if err := radius.SendAccountingEvent(cfg, ev); err != nil {
			log.Printf("netpilot radius acct: direct send failed for %s session=%s: %v", statusType, sessionID, err)
		}
		return
	}
	if _, err := ob.Enqueue(ev); err != nil {
		s.recordEvent("error", "radius", fmt.Sprintf("Accounting outbox enqueue failed (%s sid=%s): %v", statusType, sessionID, err))
		return
	}
	s.flushOutboxAsync(ob)
}

func (s *Server) flushOutboxAsync(ob *radius.AccountingOutbox) {
	if ob == nil {
		return
	}
	s.outboxWG.Add(1)
	go func() {
		defer s.outboxWG.Done()
		if _, _, err := ob.ProcessDue(s.radiusClientConfig(), 16); err != nil {
			log.Printf("netpilot radius outbox: flush error: %v", err)
		}
	}()
}

// WaitAccounting waits for any background accounting outbox flush goroutines to finish.
func (s *Server) WaitAccounting() {
	s.outboxWG.Wait()
}

// EmitAccountingOnOff sends RFC 2866 Accounting-On (startup) or Accounting-Off (shutdown)
// when explicitly enabled via UCI radius_acct_on_off.
func (s *Server) EmitAccountingOnOff(statusType string, cause uint32) {
	s.mu.RLock()
	enabled := s.RadiusAcctOnOff
	mode := uci.NormalizeRadiusMode(s.RadiusMode)
	s.mu.RUnlock()
	if !enabled || mode == "off" {
		return
	}
	cfg := s.radiusClientConfig()
	ob := s.ensureOutbox()
	nasIP, _ := cfg.EffectiveNASIP(true)
	ev := radius.AccountingEvent{
		StatusType: statusType,
		NASID:      cfg.NASID,
		NASIP:      nasIP,
		TermCause:  cause,
		EventTime:  time.Now().UTC().Unix(),
	}
	if ob == nil {
		_ = radius.SendAccountingEvent(cfg, ev)
		return
	}
	if err := ob.EnqueueAndSend(cfg, ev); err != nil {
		log.Printf("netpilot radius acct: %s queued/failed: %v", statusType, err)
	}
}

// stopEventID returns a deterministic event identifier for a session's Accounting-Stop
// so crash recovery and repeated reconciliation are idempotent in the Accounting Outbox.
func stopEventID(sess db.Session) string {
	return "stop-" + sess.EffectiveAcctSessionID() + "-" + strconv.FormatInt(sess.ID, 10)
}

func (s *Server) shouldEmitRadiusStop(sess db.Session) bool {
	return s.getPortalSettings().RadiusAccounting || sess.AuthSource == "radius"
}

func (s *Server) enqueueDurableStop(sess db.Session, pending *db.PendingAccountingStop) error {
	if pending == nil {
		return nil
	}
	ob := s.ensureOutbox()
	if ob == nil {
		return fmt.Errorf("accounting outbox unavailable for Stop sid=%s", sess.EffectiveAcctSessionID())
	}
	cfg := s.radiusClientConfig()
	nasIP, ipErr := cfg.EffectiveNASIP(true)
	if ipErr != nil {
		log.Printf("netpilot radius acct: %v", ipErr)
	}
	if sess.NASIPAddress != "" && nasIP == "" {
		nasIP = sess.NASIPAddress
	}
	nasID := cfg.NASID
	if sess.NASIdentifier != "" {
		nasID = sess.NASIdentifier
	}
	ev := radius.AccountingEvent{
		ID:             pending.EventID,
		StatusType:     "Stop",
		Username:       sess.Username,
		SessionID:      sess.EffectiveAcctSessionID(),
		IP:             sess.IP,
		MAC:            sess.MAC,
		NASID:          nasID,
		NASIP:          nasIP,
		BytesIn:        pending.BytesIn,
		BytesOut:       pending.BytesOut,
		SessionTimeSec: pending.SessionTimeSec,
		TermCause:      pending.Cause,
		EventTime:      time.Now().UTC().Unix(),
	}
	if evTime, err := time.Parse(time.RFC3339, pending.RequestedAt); err == nil {
		ev.EventTime = evTime.Unix()
	}
	if _, err := ob.Enqueue(ev); err != nil {
		return fmt.Errorf("enqueue Stop sid=%s: %w", sess.EffectiveAcctSessionID(), err)
	}
	return nil
}

// reconcilePendingStops finishes any interrupted crash-safe Accounting-Stop transitions:
// deactivates still-active sessions with a durable PendingStop, enqueues the Stop event
// with its deterministic EventID into the Accounting Outbox, and clears PendingStop ONLY
// after the Outbox durably persists the event.
func (s *Server) reconcilePendingStops() {
	if s.Store == nil {
		return
	}
	pending, err := s.Store.ListPendingStopSessions()
	if err != nil {
		log.Printf("netpilot radius acct: list pending stops failed: %v", err)
		return
	}
	if len(pending) == 0 {
		return
	}
	enqueuedAny := false
	for _, sess := range pending {
		if sess.PendingStop == nil {
			continue
		}
		if sess.Active {
			if err := s.Store.DeactivateSession(sess.ID); err != nil {
				log.Printf("netpilot radius acct: reconcile deactivate sid=%s failed: %v", sess.EffectiveAcctSessionID(), err)
				continue
			}
		}
		if err := s.enqueueDurableStop(sess, sess.PendingStop); err != nil {
			s.recordEvent("error", "radius", fmt.Sprintf("Pending Stop recovery deferred (%s): %v", sess.EffectiveAcctSessionID(), err))
			continue
		}
		if err := s.Store.SetSessionPendingStop(sess.ID, nil); err != nil {
			log.Printf("netpilot radius acct: clear PendingStop sid=%s failed: %v", sess.EffectiveAcctSessionID(), err)
			continue
		}
		enqueuedAny = true
	}
	if enqueuedAny {
		s.flushOutboxAsync(s.ensureOutbox())
	}
}

func (s *Server) disconnectUserSessionsWithCause(username string, cause uint32) {
	if username == "" || s.Store == nil {
		return
	}
	sessions, err := s.Store.ListActiveSessions()
	if err != nil {
		log.Printf("netpilot: list active sessions for user %s failed: %v", username, err)
		return
	}
	for i := range sessions {
		if sessions[i].Username == username {
			s.disconnectSessionWithCause(&sessions[i], true, cause)
		}
	}
}

func (s *Server) processAccountingOutbox() {
	if s.getRadiusMode() == "off" {
		return
	}
	ob := s.ensureOutbox()
	if ob == nil {
		return
	}
	if _, _, err := ob.ProcessDue(s.radiusClientConfig(), 16); err != nil {
		log.Printf("netpilot radius outbox: persist error: %v", err)
	}
}

// StartCoAServer starts NetPilot's pure-Go RFC 3576/5176 CoA & Disconnect UDP listener
// with source IP allowlist, strict Message-Authenticator checks, exact session matching,
// and ACK-only-after-persist-and-enforce guarantees.
func (s *Server) StartCoAServer(ctx context.Context) (*radius.CoAServer, error) {
	s.mu.RLock()
	listenAddr := strings.TrimSpace(s.RadiusCoAListen)
	secret := s.RadiusSecret
	mode := uci.NormalizeRadiusMode(s.RadiusMode)
	allowNoMA := !s.RadiusRequireMsgAuth
	s.mu.RUnlock()
	if mode == "off" || listenAddr == "" {
		return nil, nil
	}
	return radius.StartCoAServerWithConfig(ctx, radius.CoAServerConfig{
		ListenAddr:             listenAddr,
		Secret:                 secret,
		AllowedClients:         s.parseCoAClientAllowlist(),
		AllowInsecureNoMsgAuth: allowNoMA,
	}, radius.CoAHandlers{
		OnDisconnectResult: s.handleCoADisconnect,
		OnCoAResult:        s.handleCoAUpdate,
	})
}

func (s *Server) handleCoADisconnect(req radius.CoARequest) radius.CoAResult {
	sess, res := s.matchCoASessionStrict(req)
	if !res.OK {
		s.recordEvent("warn", "coa", fmt.Sprintf("Disconnect-NAK cause=%d msg=%s", res.ErrorCause, res.ReplyMessage))
		return res
	}
	if err := s.disconnectSessionWithCauseErr(sess, true, radius.CauseAdminReset); err != nil {
		s.recordEvent("error", "coa", fmt.Sprintf("Disconnect failed sid=%s: %v", sess.EffectiveAcctSessionID(), err))
		return radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseSessionNotRemovable, ReplyMessage: "failed to remove session"}
	}
	s.recordEvent("info", "coa", fmt.Sprintf("Disconnect-ACK user=%s ip=%s sid=%s", sess.Username, sess.IP, sess.EffectiveAcctSessionID()))
	return radius.CoAResult{OK: true}
}

func (s *Server) handleCoAUpdate(req radius.CoARequest) radius.CoAResult {
	if !req.HasDown && !req.HasUp && !req.HasLimit && !req.HasSessionTimeout && !req.HasIdleTimeout {
		return radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseMissingAttr, ReplyMessage: "no supported CoA policy attributes provided"}
	}
	sess, res := s.matchCoASessionStrict(req)
	if !res.OK {
		s.recordEvent("warn", "coa", fmt.Sprintf("CoA-NAK cause=%d msg=%s", res.ErrorCause, res.ReplyMessage))
		return res
	}

	down, up := -1, -1
	newDown, newUp := sess.DownloadKbps, sess.UploadKbps
	if req.HasDown {
		down = req.DownloadKbps
		newDown = req.DownloadKbps
	}
	if req.HasUp {
		up = req.UploadKbps
		newUp = req.UploadKbps
	}
	lim := int64(-1)
	newLim := sess.TrafficLimitBytes
	if req.HasLimit {
		lim = req.TrafficLimitBytes
		newLim = req.TrafficLimitBytes
	}
	sTo, iTo := -1, -1
	newSTo, newITo := sess.SessionTimeoutSec, sess.IdleTimeoutSec
	if req.HasSessionTimeout {
		sTo = req.SessionTimeoutSec
		newSTo = req.SessionTimeoutSec
	}
	if req.HasIdleTimeout {
		iTo = req.IdleTimeoutSec
		newITo = req.IdleTimeoutSec
	}

	// 1. Persist pending policy BEFORE touching kernel tc/nft rules (crash recovery record).
	pending := &db.PendingCoAPolicy{
		PrevDownloadKbps:      sess.DownloadKbps,
		PrevUploadKbps:        sess.UploadKbps,
		PrevTrafficLimitBytes: sess.TrafficLimitBytes,
		PrevSessionTimeoutSec: sess.SessionTimeoutSec,
		PrevIdleTimeoutSec:    sess.IdleTimeoutSec,
		NewDownloadKbps:       newDown,
		NewUploadKbps:         newUp,
		NewTrafficLimitBytes:  newLim,
		NewSessionTimeoutSec:  newSTo,
		NewIdleTimeoutSec:     newITo,
		RequestedAt:           time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.Store.SetSessionPendingCoA(sess.ID, pending); err != nil {
		s.recordEvent("error", "coa", fmt.Sprintf("CoA pending persist failed sid=%s: %v", sess.EffectiveAcctSessionID(), err))
		return radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseResourcesUnavailable, ReplyMessage: "failed to persist pending CoA policy"}
	}

	// 2. Apply kernel bandwidth enforcement and verify no error occurred.
	if sess.IP != "" && (req.HasDown || req.HasUp) {
		if err := s.applyLimitAllErr(sess.IP, newDown, newUp); err != nil {
			// Attempt rollback to previous speed limits & clear pending marker.
			_ = s.applyLimitAllErr(sess.IP, sess.DownloadKbps, sess.UploadKbps)
			_ = s.Store.SetSessionPendingCoA(sess.ID, nil)
			s.recordEvent("error", "coa", fmt.Sprintf("CoA enforce failed sid=%s (rolled back): %v", sess.EffectiveAcctSessionID(), err))
			return radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseResourcesUnavailable, ReplyMessage: "failed to apply bandwidth policy"}
		}
	}

	// 3. Commit updated session attributes and clear PendingCoA.
	updated, err := s.Store.UpdateSessionAttributes(sess.ID, down, up, lim, sTo, iTo)
	if err != nil || updated == nil {
		if sess.IP != "" && (req.HasDown || req.HasUp) {
			_ = s.applyLimitAllErr(sess.IP, sess.DownloadKbps, sess.UploadKbps)
		}
		_ = s.Store.SetSessionPendingCoA(sess.ID, nil)
		s.recordEvent("error", "coa", fmt.Sprintf("CoA commit failed sid=%s (rolled back): %v", sess.EffectiveAcctSessionID(), err))
		return radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseResourcesUnavailable, ReplyMessage: "failed to commit CoA session state"}
	}
	s.recordEvent("info", "coa", fmt.Sprintf("CoA-ACK user=%s sid=%s down=%dkbps up=%dkbps limit=%dB", updated.Username, updated.EffectiveAcctSessionID(), updated.DownloadKbps, updated.UploadKbps, updated.TrafficLimitBytes))
	return radius.CoAResult{OK: true}
}

// matchCoASessionStrict enforces exact, unambiguous session identification per RFC 5176.
// - Rejects missing selectors (402 Missing Attribute).
// - Rejects NAS-Identifier / NAS-IP-Address mismatches (503).
// - Requires ALL supplied session selectors to match (never OR-picks a conflicting session).
// - Rejects ambiguous multi-session matches (e.g. Username-only with >1 active session).
func (s *Server) matchCoASessionStrict(req radius.CoARequest) (*db.Session, radius.CoAResult) {
	if req.SessionID == "" && req.IP == "" && req.MAC == "" && req.Username == "" {
		return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseMissingAttr, ReplyMessage: "at least one session identifier is required"}
	}
	cfg := s.radiusClientConfig()
	if req.NASID != "" && cfg.NASID != "" && req.NASID != cfg.NASID {
		return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseSessionNotFound, ReplyMessage: "NAS-Identifier mismatch"}
	}
	if req.NASIP != "" {
		expected, err := cfg.EffectiveNASIP(true)
		if err != nil {
			return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseResourcesUnavailable, ReplyMessage: "unable to verify configured NAS-IP-Address"}
		}
		if req.NASIP != expected {
			return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseSessionNotFound, ReplyMessage: "NAS-IP-Address mismatch"}
		}
	}

	sessions, err := s.Store.ListActiveSessions()
	if err != nil {
		return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseResourcesUnavailable, ReplyMessage: "failed to read active sessions"}
	}

	var matches []*db.Session
	for i := range sessions {
		ss := &sessions[i]
		if req.SessionID != "" {
			if ss.EffectiveAcctSessionID() != req.SessionID && fmt.Sprintf("np-%d", ss.ID) != req.SessionID {
				continue
			}
		}
		if req.IP != "" && ss.IP != req.IP {
			continue
		}
		if req.MAC != "" && !strings.EqualFold(ss.MAC, req.MAC) {
			continue
		}
		if req.Username != "" && ss.Username != req.Username {
			continue
		}
		matches = append(matches, ss)
	}
	if len(matches) == 0 {
		return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseSessionNotFound, ReplyMessage: "no matching active session"}
	}
	if len(matches) > 1 {
		return nil, radius.CoAResult{OK: false, ErrorCause: radius.ErrCauseInvalidRequest, ReplyMessage: "ambiguous match: multiple active sessions found; specify Acct-Session-Id or Framed-IP-Address"}
	}
	return matches[0], radius.CoAResult{OK: true}
}

func (s *Server) handleRadiusOutbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ob := s.ensureOutbox()
	if ob == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "accounting outbox unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, ob.Status())
}

func (s *Server) handleRadiusTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Server   string `json:"server"`
		AuthPort int    `json:"auth_port"`
		Secret   string `json:"secret"`
		NASID    string `json:"nas_id"`
		NASIP    string `json:"nas_ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	cfg := s.radiusClientConfig()
	if strings.TrimSpace(req.Server) != "" {
		cfg.Server = strings.TrimSpace(req.Server)
	}
	if req.AuthPort > 0 && req.AuthPort <= 65535 {
		cfg.AuthPort = req.AuthPort
	}
	if req.Secret != "" {
		cfg.Secret = req.Secret
	}
	if strings.TrimSpace(req.NASID) != "" {
		cfg.NASID = strings.TrimSpace(req.NASID)
	}
	if strings.TrimSpace(req.NASIP) != "" {
		cfg.NASIP = strings.TrimSpace(req.NASIP)
	}
	rep, err := radius.Authenticate(cfg, strings.TrimSpace(req.Username), req.Password, "127.0.0.1", "")
	if err != nil {
		s.recordEvent("error", "radius", fmt.Sprintf("RADIUS test failed user=%s: %v", req.Username, err))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	state := "rejected"
	if rep.Accepted {
		state = "accepted"
	} else if rep.Challenge {
		state = "challenge"
	}
	s.recordEvent("info", "radius", fmt.Sprintf("RADIUS test user=%s result=%s", req.Username, state))
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleRadiusCoA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username          string `json:"username"`
		SessionID         string `json:"session_id"`
		IP                string `json:"ip"`
		MAC               string `json:"mac"`
		DownloadKbps      *int   `json:"download_kbps"`
		UploadKbps        *int   `json:"upload_kbps"`
		TrafficLimitMB    *int64 `json:"traffic_limit_mb"`
		SessionTimeoutSec *int   `json:"session_timeout_sec"`
		IdleTimeoutSec    *int   `json:"idle_timeout_sec"`
		Addr              string `json:"addr"`
		Secret            string `json:"secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	coa := radius.CoARequest{
		Username:  strings.TrimSpace(req.Username),
		SessionID: strings.TrimSpace(req.SessionID),
		IP:        strings.TrimSpace(req.IP),
		MAC:       strings.TrimSpace(req.MAC),
	}
	if coa.Username == "" && coa.SessionID == "" && coa.IP == "" && coa.MAC == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username, session_id, ip, or mac is required"})
		return
	}
	if req.DownloadKbps != nil {
		coa.HasDown = true
		coa.DownloadKbps = *req.DownloadKbps
	}
	if req.UploadKbps != nil {
		coa.HasUp = true
		coa.UploadKbps = *req.UploadKbps
	}
	if req.TrafficLimitMB != nil {
		coa.HasLimit = true
		coa.TrafficLimitBytes = *req.TrafficLimitMB * 1024 * 1024
	}
	if req.SessionTimeoutSec != nil {
		coa.HasSessionTimeout = true
		coa.SessionTimeoutSec = *req.SessionTimeoutSec
	}
	if req.IdleTimeoutSec != nil {
		coa.HasIdleTimeout = true
		coa.IdleTimeoutSec = *req.IdleTimeoutSec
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
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "radius_coa_listen is not configured and no addr was specified"})
		return
	}
	ack, msg, err := radius.SendCoAPacketWithOpts(target, secret, coa, 2*time.Second, allowNoMA)
	if err != nil {
		s.recordEvent("error", "coa", fmt.Sprintf("CoA API failed target=%s: %v", target, err))
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "message": msg})
		return
	}
	if !ack {
		s.recordEvent("warn", "coa", fmt.Sprintf("CoA API NAK target=%s user=%s ip=%s msg=%s", target, coa.Username, coa.IP, msg))
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": msg, "message": msg})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}
