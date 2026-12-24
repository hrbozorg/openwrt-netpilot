package portal

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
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
	return s.ensureOutboxContext(context.Background())
}

// ensureOutboxContext acquires Server.mu and initializes the persistent Accounting Outbox
// with ctx-cancellable lock waits (no detached goroutines, no post-deadline init work).
// Synchronous filesystem syscalls (MkdirAll, ReadFile, Write, Rename, fsync, dir fsync)
// cannot be forcibly interrupted by Go context cancellation once entered and may exceed
// the nominal deadline on slow or stalled storage.
func (s *Server) ensureOutboxContext(ctx context.Context) *radius.AccountingOutbox {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := lockRWMutexWriteContext(ctx, &s.mu); err != nil {
		msg := fmt.Sprintf("outbox init lock canceled: %v", err)
		s.outboxLifeMu.Lock()
		s.outboxInitErr = msg
		s.outboxLifeMu.Unlock()
		return nil
	}
	defer s.mu.Unlock()
	if s.Outbox != nil {
		s.outboxLifeMu.Lock()
		s.outboxInitErr = ""
		s.outboxLifeMu.Unlock()
		return s.Outbox
	}
	if err := ctx.Err(); err != nil {
		msg := fmt.Sprintf("outbox init canceled before open: %v", err)
		s.outboxLifeMu.Lock()
		s.outboxInitErr = msg
		s.outboxLifeMu.Unlock()
		return nil
	}
	dir := ""
	if s.Store != nil {
		dir = s.Store.Dir()
	}
	ob, err := radius.NewAccountingOutboxContext(ctx, dir, radius.DefaultOutboxMaxEvents)
	if err != nil {
		msg := fmt.Sprintf("init error: %v", err)
		log.Printf("netpilot radius outbox: init error (%s): %v", dir, err)
		s.outboxLifeMu.Lock()
		s.outboxInitErr = msg
		s.outboxLifeMu.Unlock()
		return nil
	}
	s.Outbox = ob
	s.outboxLifeMu.Lock()
	s.outboxInitErr = ""
	s.outboxLifeMu.Unlock()
	return ob
}

const maxDeferredAcctEvents = 256

// deferAccountingEvent buffers an unpersisted Start, Interim-Update, or NAS On/Off event
// in memory solely for retry once the persistent Outbox recovers.
// It returns a non-nil error if the bounded queue is full and no Interim-Update can be evicted.
// IMPORTANT: Deferred events are NOT crash-safe and do NOT carry at-least-once guarantees
// until successfully persisted into the Accounting Outbox. Accounting-Stop uses durable
// PendingAccountingStop in sessions.json instead.
func (s *Server) deferAccountingEvent(ev radius.AccountingEvent, cause error) error {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	if cause != nil {
		s.outboxInitErr = cause.Error()
	}
	// Deduplicate by exact event ID.
	if ev.ID != "" {
		for _, cur := range s.deferredAcct {
			if cur.ID == ev.ID {
				return nil
			}
		}
	}
	// Coalesce pending Interim-Update for the same session to keep latest counters.
	if ev.StatusType == "Interim-Update" && ev.SessionID != "" {
		for i := len(s.deferredAcct) - 1; i >= 0; i-- {
			if s.deferredAcct[i].SessionID == ev.SessionID && s.deferredAcct[i].StatusType == "Interim-Update" {
				s.deferredAcct[i] = ev
				return nil
			}
		}
	}
	if len(s.deferredAcct) >= maxDeferredAcctEvents {
		// Evict oldest Interim-Update if available before rejecting newest event.
		evicted := false
		for i := 0; i < len(s.deferredAcct); i++ {
			if s.deferredAcct[i].StatusType == "Interim-Update" {
				evictedEv := s.deferredAcct[i]
				s.deferredAcct = append(s.deferredAcct[:i], s.deferredAcct[i+1:]...)
				s.deferredDropped++
				log.Printf("netpilot radius acct: WARN deferred in-memory queue full (%d/%d, total_dropped=%d); evicted %s sid=%s to accept %s sid=%s",
					maxDeferredAcctEvents, maxDeferredAcctEvents, s.deferredDropped,
					evictedEv.StatusType, evictedEv.SessionID, ev.StatusType, ev.SessionID)
				evicted = true
				break
			}
		}
		if !evicted {
			s.deferredDropped++
			dropErr := fmt.Errorf("deferred in-memory queue full (%d/%d, total_dropped=%d); rejected %s sid=%s",
				len(s.deferredAcct), maxDeferredAcctEvents, s.deferredDropped, ev.StatusType, ev.SessionID)
			log.Printf("netpilot radius acct: ERROR %v", dropErr)
			return dropErr
		}
	}
	s.deferredAcct = append(s.deferredAcct, ev)
	return nil
}

func (s *Server) deferredAcctCount() int {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	return len(s.deferredAcct)
}

func (s *Server) deferredAcctDropped() int64 {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	return s.deferredDropped
}

func (s *Server) lastOutboxError() string {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	return s.outboxInitErr
}

// flushDeferredAccounting transfers any in-memory deferred events into the persistent Outbox
// in FIFO order once the Outbox is available again. Flushes are serialized via deferredFlushMu
// (lock order: deferredFlushMu -> outboxLifeMu), and removal is strictly by confirmed event ID
// so concurrently appended events are NEVER overwritten or lost on partial failure.
func (s *Server) flushDeferredAccounting(ob *radius.AccountingOutbox) int {
	if ob == nil {
		return 0
	}
	s.deferredFlushMu.Lock()
	defer s.deferredFlushMu.Unlock()

	s.outboxLifeMu.Lock()
	if len(s.deferredAcct) == 0 {
		s.outboxLifeMu.Unlock()
		return 0
	}
	pending := append([]radius.AccountingEvent(nil), s.deferredAcct...)
	s.outboxLifeMu.Unlock()

	doneIDs := make(map[string]bool, len(pending))
	doneNoID := make([]radius.AccountingEvent, 0)
	enqueued := 0
	var flushErr error
	var failedEv radius.AccountingEvent
	enqFn := s.deferredEnqueueFn
	if enqFn != nil {
		for _, ev := range pending {
			if _, err := enqFn(ob, ev); err != nil {
				flushErr = err
				failedEv = ev
				break
			}
			if ev.ID != "" {
				doneIDs[ev.ID] = true
			} else {
				doneNoID = append(doneNoID, ev)
			}
			enqueued++
		}
	} else {
		confirmed, err := ob.EnqueueBatch(pending)
		for _, ev := range confirmed {
			if ev.ID != "" {
				doneIDs[ev.ID] = true
			} else {
				doneNoID = append(doneNoID, ev)
			}
			enqueued++
		}
		if err != nil {
			flushErr = err
			if len(confirmed) < len(pending) {
				failedEv = pending[len(confirmed)]
			}
		}
	}

	s.outboxLifeMu.Lock()
	if enqueued > 0 {
		kept := make([]radius.AccountingEvent, 0, len(s.deferredAcct))
		for _, cur := range s.deferredAcct {
			if cur.ID != "" && doneIDs[cur.ID] {
				continue
			}
			if cur.ID == "" && len(doneNoID) > 0 {
				matched := false
				for i, d := range doneNoID {
					if d == cur {
						doneNoID = append(doneNoID[:i], doneNoID[i+1:]...)
						matched = true
						break
					}
				}
				if matched {
					continue
				}
			}
			kept = append(kept, cur)
		}
		s.deferredAcct = kept
	}
	if flushErr != nil {
		s.outboxInitErr = flushErr.Error()
		s.outboxLifeMu.Unlock()
		log.Printf("netpilot radius outbox: deferred event flush paused at %s sid=%s (enqueued=%d): %v",
			failedEv.StatusType, failedEv.SessionID, enqueued, flushErr)
		return enqueued
	}
	if len(s.deferredAcct) == 0 {
		s.outboxInitErr = ""
	}
	s.outboxLifeMu.Unlock()
	return enqueued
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
	_ = s.sendRadiusAccountingWithCauseErr(statusType, username, sessionID, ip, mac, bytesIn, bytesOut, sessionTimeSec, 0)
}

func (s *Server) sendRadiusAccountingWithCause(statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int, cause uint32) {
	_ = s.sendRadiusAccountingWithCauseErr(statusType, username, sessionID, ip, mac, bytesIn, bytesOut, sessionTimeSec, cause)
}

// sendRadiusAccountingWithCauseErr durably enqueues the event into the persistent Accounting Outbox
// BEFORE attempting network delivery. It NEVER performs an untracked direct UDP send when the
// Outbox is unavailable or enqueue fails; instead it records an observable error, defers non-Stop
// events in memory for retry when the Outbox recovers (explicitly NOT durable until enqueued),
// and returns the error.
func (s *Server) sendRadiusAccountingWithCauseErr(statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int, cause uint32) error {
	cfg := s.radiusClientConfig()
	ob := s.ensureOutbox()
	nasIP, ipErr := cfg.EffectiveNASIP(true)
	if ipErr != nil {
		log.Printf("netpilot radius acct: %v", ipErr)
	}
	now := time.Now().UTC()
	evID := fmt.Sprintf("%s-%s-%d", strings.ToLower(statusType), sessionID, now.UnixNano())
	ev := radius.AccountingEvent{
		ID:             evID,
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
		EventTime:      now.Unix(),
	}
	if ob == nil {
		err := fmt.Errorf("accounting outbox unavailable for %s sid=%s (%s)", statusType, sessionID, s.lastOutboxError())
		if statusType != "Stop" {
			if defErr := s.deferAccountingEvent(ev, err); defErr != nil {
				s.recordEvent("error", "radius", err.Error()+fmt.Sprintf(" (REJECTED; NOT buffered: %v)", defErr))
				log.Printf("netpilot radius acct: ERROR %v (REJECTED; NOT buffered: %v)", err, defErr)
				return fmt.Errorf("%w: %v", err, defErr)
			}
			s.recordEvent("error", "radius", err.Error()+" (deferred in memory; NOT sent directly and NOT crash-safe until Outbox recovers)")
		} else {
			s.recordEvent("error", "radius", err.Error()+" (Stop requires durable PendingStop; NOT sent directly)")
		}
		log.Printf("netpilot radius acct: ERROR %v", err)
		return err
	}
	_ = s.flushDeferredAccounting(ob)
	if _, err := ob.Enqueue(ev); err != nil {
		if statusType != "Stop" {
			if defErr := s.deferAccountingEvent(ev, err); defErr != nil {
				s.recordEvent("error", "radius", fmt.Sprintf("Accounting outbox enqueue failed (%s sid=%s): %v (REJECTED; NOT buffered: %v)", statusType, sessionID, err, defErr))
				log.Printf("netpilot radius acct: ERROR enqueue failed (%s sid=%s): %v (REJECTED; NOT buffered: %v)", statusType, sessionID, err, defErr)
				return fmt.Errorf("%w: %v", err, defErr)
			}
			s.recordEvent("error", "radius", fmt.Sprintf("Accounting outbox enqueue failed (%s sid=%s): %v (deferred in memory; NOT crash-safe until Outbox recovers)", statusType, sessionID, err))
		} else {
			s.recordEvent("error", "radius", fmt.Sprintf("Accounting outbox enqueue failed (%s sid=%s): %v (Stop remains in durable PendingStop)", statusType, sessionID, err))
		}
		log.Printf("netpilot radius acct: ERROR enqueue failed (%s sid=%s): %v", statusType, sessionID, err)
		return err
	}
	s.flushOutboxAsync(ob)
	return nil
}

// flushOutboxAsync schedules a background outbox delivery pass safely without racing
// WaitAccounting or ShutdownAccounting (guarded by outboxLifeMu + outboxIdle Cond).
func (s *Server) flushOutboxAsync(ob *radius.AccountingOutbox) {
	if ob == nil {
		return
	}
	s.outboxLifeMu.Lock()
	if s.outboxDraining {
		s.outboxLifeMu.Unlock()
		return
	}
	if s.outboxIdle == nil {
		s.outboxIdle = sync.NewCond(&s.outboxLifeMu)
	}
	s.outboxActive++
	s.outboxLifeMu.Unlock()
	go func() {
		defer func() {
			s.outboxLifeMu.Lock()
			s.outboxActive--
			if s.outboxActive == 0 && s.outboxIdle != nil {
				s.outboxIdle.Broadcast()
			}
			s.outboxLifeMu.Unlock()
		}()
		if _, _, err := ob.ProcessDue(s.radiusClientConfig(), 16); err != nil {
			log.Printf("netpilot radius outbox: flush error: %v", err)
		}
	}()
}

// WaitAccounting waits until all currently running background accounting outbox flush
// goroutines complete. Safe to call concurrently with flushOutboxAsync.
func (s *Server) WaitAccounting() {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	if s.outboxIdle == nil {
		s.outboxIdle = sync.NewCond(&s.outboxLifeMu)
	}
	for s.outboxActive > 0 {
		s.outboxIdle.Wait()
	}
}

// ShutdownAccounting permanently prevents new async accounting flushes from starting and waits
// for all in-flight flush goroutines to exit cleanly.
func (s *Server) ShutdownAccounting() {
	s.outboxLifeMu.Lock()
	defer s.outboxLifeMu.Unlock()
	s.outboxDraining = true
	if s.outboxIdle == nil {
		s.outboxIdle = sync.NewCond(&s.outboxLifeMu)
	}
	for s.outboxActive > 0 {
		s.outboxIdle.Wait()
	}
}

// ShutdownAccountingWithTimeout permanently closes the async accounting flush gate immediately
// and waits up to timeout for any in-flight async flush goroutines to exit.
// It never reopens the gate. If timeout <= 0, it waits indefinitely like ShutdownAccounting.
func (s *Server) ShutdownAccountingWithTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		s.ShutdownAccounting()
		return nil
	}
	s.outboxLifeMu.Lock()
	s.outboxDraining = true
	active := s.outboxActive
	if s.outboxIdle == nil {
		s.outboxIdle = sync.NewCond(&s.outboxLifeMu)
	}
	s.outboxLifeMu.Unlock()
	if active == 0 {
		return nil
	}
	done := make(chan struct{})
	go func() {
		s.ShutdownAccounting()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		s.outboxLifeMu.Lock()
		rem := s.outboxActive
		s.outboxLifeMu.Unlock()
		return fmt.Errorf("timed out after %s waiting for %d active accounting flush(es)", timeout, rem)
	}
}

// AccountingOffStatus classifies shutdown/startup NAS Accounting-On/Off persistence & delivery truthfully.
type AccountingOffStatus string

const (
	AcctOffDisabled                    AccountingOffStatus = "disabled"
	AcctOffDelivered                   AccountingOffStatus = "delivered"
	AcctOffDeliveredCleanupIncomplete  AccountingOffStatus = "delivered_cleanup_incomplete"
	AcctOffDeliveredPendingMaterialize AccountingOffStatus = "delivered_pending_materialize"
	AcctOffDeliveredCommitUncertain    AccountingOffStatus = "delivered_commit_uncertain"
	AcctOffCommitUncertain             AccountingOffStatus = "commit_uncertain"
	AcctOffPersistedPendingDelivery    AccountingOffStatus = "persisted_pending_delivery"
	AcctOffPersistFailed               AccountingOffStatus = "persist_failed"
)

// AccountingOffReport separates durable enqueue outcome from actual server acknowledgment.
type AccountingOffReport struct {
	Status  AccountingOffStatus `json:"status"`
	EventID string              `json:"event_id,omitempty"`
	Detail  string              `json:"detail,omitempty"`
	Err     error               `json:"-"`
}

const defaultAcctOffDeliveryTimeout = 5 * time.Second

// EmitAccountingOnOff durably enqueues and attempts to deliver RFC 2866 Accounting-On (startup)
// or Accounting-Off (shutdown) when explicitly enabled via UCI radius_acct_on_off.
// When the Outbox is unavailable, it NEVER sends an untracked direct UDP packet.
func (s *Server) EmitAccountingOnOff(statusType string, cause uint32) {
	_ = s.EmitAccountingOnOffErr(statusType, cause)
}

// EmitAccountingOnOffReport durably enqueues an Accounting-On/Off event with a stable ID and
// attempts bounded delivery under ONE shared deadline covering locks, journal commit, DNS/UDP
// (single attempt), and ACK persistence while preserving strict _nas_ FIFO ordering.
func (s *Server) EmitAccountingOnOffReport(statusType string, cause uint32, timeout time.Duration) AccountingOffReport {
	s.mu.RLock()
	enabled := s.RadiusAcctOnOff
	mode := uci.NormalizeRadiusMode(s.RadiusMode)
	s.mu.RUnlock()
	if !enabled || mode == "off" {
		return AccountingOffReport{Status: AcctOffDisabled}
	}
	if timeout <= 0 {
		timeout = defaultAcctOffDeliveryTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cfg := s.radiusClientConfig()
	ob := s.ensureOutboxContext(ctx)
	if err := ctx.Err(); err != nil {
		detail := fmt.Sprintf("%s aborted before NAS-IP resolution (shared deadline expired during outbox init): %v", statusType, err)
		s.recordEvent("error", "radius", detail)
		log.Printf("netpilot radius acct: ERROR %s", detail)
		return AccountingOffReport{Status: AcctOffPersistFailed, Detail: detail, Err: err}
	}
	var nasIP string
	if ip4, ipErr := radius.ResolveNASIPv4StrictContext(ctx, cfg.EffectiveAcctServer(), cfg.AcctPort, cfg.NASIP); ipErr == nil {
		nasIP = ip4.String()
	}
	if err := ctx.Err(); err != nil {
		detail := fmt.Sprintf("%s aborted before enqueue (shared deadline expired during NAS-IP resolution): %v", statusType, err)
		s.recordEvent("error", "radius", detail)
		log.Printf("netpilot radius acct: ERROR %s", detail)
		return AccountingOffReport{Status: AcctOffPersistFailed, Detail: detail, Err: err}
	}
	now := time.Now().UTC()

	var evID string
	if statusType == "Accounting-Off" {
		// Cache one stable ID per server shutdown lifecycle so retries are idempotent.
		s.outboxLifeMu.Lock()
		if s.acctOffEventID == "" {
			s.acctOffEventID = fmt.Sprintf("nas-accounting-off-%d", now.UnixNano())
		}
		evID = s.acctOffEventID
		s.outboxLifeMu.Unlock()
	} else {
		evID = fmt.Sprintf("nas-%s-%d", strings.ToLower(statusType), now.UnixNano())
	}

	ev := radius.AccountingEvent{
		ID:         evID,
		StatusType: statusType,
		NASID:      cfg.NASID,
		NASIP:      nasIP,
		TermCause:  cause,
		EventTime:  now.Unix(),
	}
	if ob == nil {
		err := fmt.Errorf("accounting outbox unavailable for %s (%s)", statusType, s.lastOutboxError())
		if statusType == "Accounting-Off" {
			detail := fmt.Sprintf("Accounting-Off (id=%s) NOT durably stored: %v", evID, err)
			s.recordEvent("error", "radius", detail)
			log.Printf("netpilot radius acct: ERROR %s", detail)
			return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: detail, Err: err}
		}
		if defErr := s.deferAccountingEvent(ev, err); defErr != nil {
			s.recordEvent("error", "radius", err.Error()+fmt.Sprintf(" (REJECTED; NOT buffered: %v)", defErr))
			log.Printf("netpilot radius acct: ERROR %v (REJECTED; NOT buffered: %v)", err, defErr)
			return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: defErr.Error(), Err: fmt.Errorf("%w: %v", err, defErr)}
		}
		s.recordEvent("error", "radius", err.Error()+" (deferred in memory; NOT sent directly and NOT crash-safe until Outbox recovers)")
		log.Printf("netpilot radius acct: ERROR %v", err)
		return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: "deferred in memory only; NOT durably stored", Err: err}
	}

	if statusType != "Accounting-Off" {
		_ = s.flushDeferredAccounting(ob)
	}
	saved, enqStage, enqErr := ob.EnqueueContext(ctx, ev)
	if !enqStage.WasRenamed() {
		if statusType == "Accounting-Off" {
			detail := fmt.Sprintf("Accounting-Off (id=%s) NOT durably stored: %v", evID, enqErr)
			s.recordEvent("error", "radius", detail)
			log.Printf("netpilot radius acct: ERROR %s", detail)
			return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: detail, Err: enqErr}
		}
		if defErr := s.deferAccountingEvent(ev, enqErr); defErr != nil {
			s.recordEvent("error", "radius", fmt.Sprintf("%s enqueue failed: %v (REJECTED; NOT buffered: %v)", statusType, enqErr, defErr))
			log.Printf("netpilot radius acct: ERROR %s enqueue failed: %v (REJECTED; NOT buffered: %v)", statusType, enqErr, defErr)
			return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: defErr.Error(), Err: fmt.Errorf("%w: %v", enqErr, defErr)}
		}
		s.recordEvent("error", "radius", fmt.Sprintf("%s enqueue failed: %v (deferred in memory; NOT crash-safe until Outbox recovers)", statusType, enqErr))
		log.Printf("netpilot radius acct: ERROR %s enqueue failed: %v", statusType, enqErr)
		return AccountingOffReport{Status: AcctOffPersistFailed, EventID: evID, Detail: "deferred in memory only; NOT durably stored", Err: enqErr}
	}
	targetID := saved.ID
	if targetID == "" {
		targetID = evID
	}
	if enqStage == radius.CommitStageTxnRenamedUncertain {
		detail := fmt.Sprintf("%s (id=%s) journal renamed but dir fsync failed (durability uncertain): %v", statusType, targetID, enqErr)
		s.recordEvent("warn", "radius", detail)
		log.Printf("netpilot radius acct: WARN %s", detail)
		return AccountingOffReport{Status: AcctOffCommitUncertain, EventID: targetID, Detail: detail, Err: enqErr}
	}
	if enqStage == radius.CommitStageTxnDurable {
		// Journal + dir entry are durable; targets not yet materialized.
		detail := fmt.Sprintf("%s (id=%s) durably journaled, pending delivery (materialization incomplete: %v)", statusType, targetID, enqErr)
		s.recordEvent("warn", "radius", detail)
		log.Printf("netpilot radius acct: WARN %s", detail)
		return AccountingOffReport{Status: AcctOffPersistedPendingDelivery, EventID: targetID, Detail: detail, Err: enqErr}
	}

	// Deliver in strict _nas_ FIFO order under the remaining shared ctx deadline.
	res := ob.TryProcessEventContext(ctx, cfg, targetID)
	if res.Acked {
		switch res.Stage {
		case radius.CommitStageFinalized:
			return AccountingOffReport{Status: AcctOffDelivered, EventID: targetID, Detail: statusType + " acknowledged by server"}
		case radius.CommitStageTargetsDurable:
			detail := fmt.Sprintf("%s (id=%s) acknowledged by server and target files durable, but journal cleanup incomplete: %v", statusType, targetID, res.CommitErr)
			s.recordEvent("warn", "radius", detail)
			log.Printf("netpilot radius acct: WARN %s", detail)
			return AccountingOffReport{Status: AcctOffDeliveredCleanupIncomplete, EventID: targetID, Detail: detail, Err: res.CommitErr}
		case radius.CommitStageTxnDurable:
			detail := fmt.Sprintf("%s (id=%s) acknowledged by server and ACK journaled, but target-file materialization incomplete: %v", statusType, targetID, res.CommitErr)
			s.recordEvent("warn", "radius", detail)
			log.Printf("netpilot radius acct: WARN %s", detail)
			return AccountingOffReport{Status: AcctOffDeliveredPendingMaterialize, EventID: targetID, Detail: detail, Err: res.CommitErr}
		case radius.CommitStageTxnRenamedUncertain:
			detail := fmt.Sprintf("%s (id=%s) acknowledged by server and ACK journal renamed, but dir fsync failed (ACK durability uncertain): %v", statusType, targetID, res.CommitErr)
			s.recordEvent("warn", "radius", detail)
			log.Printf("netpilot radius acct: WARN %s", detail)
			return AccountingOffReport{Status: AcctOffDeliveredCommitUncertain, EventID: targetID, Detail: detail, Err: res.CommitErr}
		}
	}
	sendErr := res.Err
	if sendErr == nil {
		sendErr = fmt.Errorf("%s (id=%s) remains pending delivery in outbox", statusType, targetID)
	}
	detail := fmt.Sprintf("%s (id=%s) durably persisted, pending delivery: %v", statusType, targetID, sendErr)
	s.recordEvent("warn", "radius", detail)
	log.Printf("netpilot radius acct: WARN %s", detail)
	return AccountingOffReport{
		Status:  AcctOffPersistedPendingDelivery,
		EventID: targetID,
		Detail:  detail,
		Err:     sendErr,
	}
}

// EmitAccountingOnOffErr is the error-returning form of EmitAccountingOnOff.
func (s *Server) EmitAccountingOnOffErr(statusType string, cause uint32) error {
	rep := s.EmitAccountingOnOffReport(statusType, cause, defaultAcctOffDeliveryTimeout)
	if rep.Status == AcctOffDisabled || rep.Status == AcctOffDelivered {
		return nil
	}
	if rep.Err != nil {
		return rep.Err
	}
	return fmt.Errorf("%s status=%s: %s", statusType, rep.Status, rep.Detail)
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
	if ob := s.ensureOutbox(); ob != nil {
		_ = s.flushDeferredAccounting(ob)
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
	_ = s.flushDeferredAccounting(ob)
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
	deferred := s.deferredAcctCount()
	dropped := s.deferredAcctDropped()
	initErr := s.lastOutboxError()
	if ob == nil {
		dir := ""
		if s.Store != nil {
			dir = s.Store.Dir()
		}
		if qActive, qReason := radius.CheckQuarantine(dir); qActive {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"available":         false,
				"quarantined":       true,
				"quarantine_reason": qReason,
				"error":             "accounting outbox quarantined",
				"last_error":        qReason,
				"deferred_count":    deferred,
				"deferred_dropped":  dropped,
			})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"available":        false,
			"error":            "accounting outbox unavailable",
			"last_error":       initErr,
			"deferred_count":   deferred,
			"deferred_dropped": dropped,
			"pending_count":    0,
		})
		return
	}
	st := ob.Status()
	if st.Quarantined {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"available":         false,
			"quarantined":       true,
			"quarantine_reason": st.QuarantineReason,
			"error":             "accounting outbox quarantined",
			"last_error":        st.LastError,
			"deferred_count":    deferred,
			"deferred_dropped":  dropped,
			"pending_count":     st.PendingCount,
		})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		radius.OutboxStatus
		Available       bool   `json:"available"`
		DeferredCount   int    `json:"deferred_count,omitempty"`
		DeferredDropped int64  `json:"deferred_dropped,omitempty"`
		InitError       string `json:"init_error,omitempty"`
	}{
		OutboxStatus:    st,
		Available:       true,
		DeferredCount:   deferred,
		DeferredDropped: dropped,
		InitError:       initErr,
	})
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
