package portal

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

func TestStrictCoASessionMatchingAndRollbackOnFailure(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	s1, err := store.UpsertSessionMeta(db.Session{
		Username:      "alice",
		IP:            "192.168.1.10",
		MAC:           "aa:bb:cc:dd:ee:01",
		AuthSource:    "radius",
		DownloadKbps:  2000,
		UploadKbps:    1000,
		AcctSessionID: "sid-alice-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.UpsertSessionMeta(db.Session{
		Username:      "alice",
		IP:            "192.168.1.20",
		MAC:           "aa:bb:cc:dd:ee:02",
		AuthSource:    "radius",
		DownloadKbps:  2000,
		UploadKbps:    1000,
		AcctSessionID: "sid-alice-2",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, []string{"br-lan"}, "coa-sec", t.TempDir())
	srv.DisableAuth = true
	srv.RadiusNASID = "edge-nas"

	// 1. Ambiguous Username-only match (2 active sessions) MUST be rejected with NAK.
	res := srv.handleCoAUpdate(radius.CoARequest{Username: "alice", HasDown: true, DownloadKbps: 5000})
	if res.OK || res.ErrorCause != radius.ErrCauseInvalidRequest {
		t.Fatalf("expected ambiguous NAK (404), got %+v", res)
	}

	// 2. Conflicting identifiers (sid-alice-1 + IP of sid-alice-2) MUST be rejected.
	res = srv.handleCoAUpdate(radius.CoARequest{SessionID: "sid-alice-1", IP: "192.168.1.20", HasDown: true, DownloadKbps: 5000})
	if res.OK || res.ErrorCause != radius.ErrCauseSessionNotFound {
		t.Fatalf("expected conflict NAK (503), got %+v", res)
	}

	// 3. NAS-Identifier mismatch MUST be rejected.
	res = srv.handleCoAUpdate(radius.CoARequest{SessionID: "sid-alice-1", NASID: "other-nas", HasDown: true, DownloadKbps: 5000})
	if res.OK || res.ErrorCause != radius.ErrCauseSessionNotFound {
		t.Fatalf("expected NAS mismatch NAK (503), got %+v", res)
	}

	// 4. Missing attributes MUST return 402.
	res = srv.handleCoAUpdate(radius.CoARequest{SessionID: "sid-alice-1"})
	if res.OK || res.ErrorCause != radius.ErrCauseMissingAttr {
		t.Fatalf("expected missing attr NAK (402), got %+v", res)
	}

	// 5. Enforcement failure returns NAK (506), clears PendingCoA, and preserves committed state!
	var calls []int
	srv.ApplyLimitFn = func(_, _ string, down, _ int) error {
		calls = append(calls, down)
		if down == 8000 {
			return errors.New("tc failed")
		}
		return nil
	}
	res = srv.handleCoAUpdate(radius.CoARequest{SessionID: "sid-alice-1", HasDown: true, DownloadKbps: 8000})
	if res.OK || res.ErrorCause != radius.ErrCauseResourcesUnavailable {
		t.Fatalf("expected enforcement failure NAK (506), got %+v", res)
	}
	if len(calls) != 2 || calls[0] != 8000 || calls[1] != 2000 {
		t.Fatalf("expected apply(8000) then rollback(2000), got %v", calls)
	}
	after, _ := store.GetSessionByID(s1.ID)
	if after.DownloadKbps != 2000 || after.PendingCoA != nil {
		t.Fatalf("session state corrupted after rollback: %+v", after)
	}

	// 6. Successful enforcement commits state and returns CoA-ACK.
	srv.ApplyLimitFn = func(_, _ string, _, _ int) error { return nil }
	res = srv.handleCoAUpdate(radius.CoARequest{SessionID: "sid-alice-1", HasDown: true, DownloadKbps: 10000})
	if !res.OK {
		t.Fatalf("expected CoA-ACK, got %+v", res)
	}
	committed, _ := store.GetSessionByID(s1.ID)
	if committed.DownloadKbps != 10000 || committed.PendingCoA != nil {
		t.Fatalf("expected committed download=10000 and cleared PendingCoA, got %+v", committed)
	}
}

func TestWizardDelegatesToBridgeAndOutboxEndpoint(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.DisableAuth = true
	h := srv.Routes()

	// POST /api/wizard must NOT mutate /etc/freeradius3 or install packages; returns 501 bridge delegation.
	req := httptest.NewRequest(http.MethodPost, "/api/wizard", bytes.NewBufferString(`{"install_missing":true}`))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotImplemented || !strings.Contains(rr.Body.String(), "netpilot-radius-bridge") {
		t.Fatalf("expected 501 bridge delegation, got %d: %s", rr.Code, rr.Body.String())
	}

	// GET /api/radius/outbox returns live outbox diagnostics.
	req2 := httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil)
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("GET /api/radius/outbox failed: %d %s", rr2.Code, rr2.Body.String())
	}
	var st radius.OutboxStatus
	if err := json.Unmarshal(rr2.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode outbox status: %v", err)
	}
	if st.MaxEvents != radius.DefaultOutboxMaxEvents {
		t.Fatalf("unexpected outbox max_events: %+v", st)
	}

	// PendingCoA crash recovery clears pending marker cleanly on startup restore.
	ss, _ := store.UpsertSessionMeta(db.Session{
		Username:      "bob",
		IP:            "192.168.1.33",
		AuthSource:    "radius",
		DownloadKbps:  3000,
		AcctSessionID: "sid-bob-1",
	})
	_ = store.SetSessionPendingCoA(ss.ID, &db.PendingCoAPolicy{NewDownloadKbps: 9000, PrevDownloadKbps: 3000})
	srv.Mode = "captive_portal"
	srv.ApplyLimitFn = func(_, _ string, _, _ int) error { return nil }
	srv.restoreActiveSessions()
	rec, _ := store.GetSessionByID(ss.ID)
	if rec.PendingCoA != nil || rec.DownloadKbps != 3000 {
		t.Fatalf("expected PendingCoA cleared and committed 3000 preserved, got %+v", rec)
	}
}

func TestCrashSafeStopOutboxFullAndIdempotentRecovery(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ob, err := radius.NewAccountingOutbox(store.Dir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error { return nil })

	// Fill outbox capacity (1/1).
	if _, err := ob.Enqueue(radius.AccountingEvent{StatusType: "Start", SessionID: "filler", Username: "f"}); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusServer = "127.0.0.1"
	srv.Outbox = ob

	ss, err := store.UpsertSessionMeta(db.Session{
		Username:      "alice",
		IP:            "192.168.1.55",
		MAC:           "aa:bb:cc:dd:ee:55",
		AuthSource:    "radius",
		AcctSessionID: "sid-alice-full",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Disconnect must return an error because outbox is full, AND retain PendingStop on the session.
	if err := srv.disconnectSessionWithCauseErr(&ss, false, radius.CauseAdminReset); err == nil {
		t.Fatal("expected error when outbox is full during Accounting-Stop")
	}
	pending, err := store.ListPendingStopSessions()
	if err != nil || len(pending) != 1 || pending[0].PendingStop == nil {
		t.Fatalf("expected PendingStop retained for recovery, got %+v err=%v", pending, err)
	}
	if pending[0].Active {
		t.Fatal("expected session deactivated after PendingStop persisted")
	}

	// Free outbox slot -> reconcilePendingStops recovers the Stop exactly once.
	if _, _, err := ob.ProcessDue(radius.ClientConfig{Server: "127.0.0.1", Secret: "strong-secret-0001"}, 4); err != nil {
		t.Fatal(err)
	}
	var stops []string
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		if ev.StatusType == "Stop" {
			stops = append(stops, ev.ID)
		}
		return nil
	})
	srv.reconcilePendingStops()
	// Repeated reconciliation must NOT create duplicate logical Stop records.
	srv.reconcilePendingStops()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ob.Status().PendingCount == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if p2, _ := store.ListPendingStopSessions(); len(p2) != 0 {
		t.Fatalf("expected PendingStop cleared after recovery, got %+v", p2)
	}
	if len(stops) != 1 || stops[0] != stopEventID(ss) {
		t.Fatalf("expected exactly one Stop with ID %s, got %v", stopEventID(ss), stops)
	}
}

func TestCrashSafeStopRecoveryFromInterruptedStage(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusServer = "127.0.0.1"
	ob, _ := radius.NewAccountingOutbox(store.Dir(), 8)
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error { return nil })
	srv.Outbox = ob

	// Simulate crash AFTER SetSessionPendingStop but BEFORE DeactivateSession.
	ss, _ := store.UpsertSessionMeta(db.Session{
		Username:      "carol",
		IP:            "192.168.1.77",
		AuthSource:    "radius",
		AcctSessionID: "sid-carol-crash",
	})
	if err := store.SetSessionPendingStop(ss.ID, &db.PendingAccountingStop{
		EventID:        stopEventID(ss),
		Cause:          radius.CauseAdminReset,
		SessionTimeSec: 120,
		BytesIn:        500,
		BytesOut:       250,
		RequestedAt:    time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	srv.restoreActiveSessions()
	after, _ := store.GetSessionByID(ss.ID)
	if after.Active || after.PendingStop != nil {
		t.Fatalf("expected interrupted session deactivated and PendingStop cleared, got %+v", after)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ob.Status().TotalAcked >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ob.Status().TotalAcked != 1 {
		t.Fatalf("expected recovered Stop delivered once, got %+v", ob.Status())
	}
}

func TestPortalLogoutAndUserDisableDeleteEmitStop(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var events []string
	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusServer = "127.0.0.1"
	ps, _ := store.GetPortalSettings()
	ps.RadiusAccounting = true
	_ = store.UpdatePortalSettings(ps)

	ob, _ := radius.NewAccountingOutbox(store.Dir(), 16)
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		if ev.StatusType == "Stop" {
			events = append(events, ev.SessionID)
		}
		return nil
	})
	srv.Outbox = ob

	// 1. Portal logout emits Stop.
	_, _ = store.UpsertSessionMeta(db.Session{
		Username:      "u_logout",
		IP:            "192.168.1.90",
		AuthSource:    "radius",
		AcctSessionID: "sid-logout",
	})
	req := httptest.NewRequest(http.MethodGet, "/portal/logout", nil)
	req.RemoteAddr = "192.168.1.90:54321"
	rr := httptest.NewRecorder()
	srv.handlePortalLogout(rr, req)

	// 2. PUT disable user emits Stop.
	u1 := &db.User{Username: "u_disable", Password: "pw1", Enabled: true}
	if err := store.CreateUser(u1); err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpsertSessionMeta(db.Session{
		Username:      "u_disable",
		IP:            "192.168.1.91",
		AuthSource:    "local",
		AcctSessionID: "sid-disable",
	})
	body := strings.NewReader(`{"username":"u_disable","enabled":false}`)
	reqPut := httptest.NewRequest(http.MethodPut, "/api/users/"+strconv.FormatInt(u1.ID, 10), body)
	srv.handleUserByID(httptest.NewRecorder(), reqPut)

	// 3. DELETE user emits Stop.
	u2 := &db.User{Username: "u_delete", Password: "pw2", Enabled: true}
	if err := store.CreateUser(u2); err != nil {
		t.Fatal(err)
	}
	_, _ = store.UpsertSessionMeta(db.Session{
		Username:      "u_delete",
		IP:            "192.168.1.92",
		AuthSource:    "local",
		AcctSessionID: "sid-delete",
	})
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/users/"+strconv.FormatInt(u2.ID, 10), nil)
	srv.handleUserByID(httptest.NewRecorder(), reqDel)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ob.Status().TotalAcked >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if ob.Status().TotalAcked != 3 {
		t.Fatalf("expected 3 Accounting-Stop events (logout/disable/delete), got acked=%d stops=%v", ob.Status().TotalAcked, events)
	}
}

func TestMatchCoASessionStrictNASIPFailClosed(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, _ = store.UpsertSessionMeta(db.Session{
		Username:      "alice",
		IP:            "192.168.1.40",
		AuthSource:    "radius",
		AcctSessionID: "sid-nas-test",
	})

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.RadiusServer = "127.0.0.1"
	srv.RadiusNASIP = "invalid-nas-ip"

	_, res := srv.matchCoASessionStrict(radius.CoARequest{
		SessionID: "sid-nas-test",
		NASIP:     "192.0.2.1",
	})
	if res.OK || res.ErrorCause != radius.ErrCauseResourcesUnavailable {
		t.Fatalf("expected fail-closed Error-Cause 506 when EffectiveNASIP fails, got %+v", res)
	}
}
