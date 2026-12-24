package portal

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/radius"
)

func TestAccountingOutboxUnavailableNeverSendsDirectUDP(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "acct.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Bind a real local UDP listener to prove ZERO direct UDP packets leave when Outbox is unavailable.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	udpPackets := atomic.Int64{}
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			_, _, rErr := pc.ReadFrom(buf)
			if rErr == nil {
				udpPackets.Add(1)
				continue
			}
			if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
	}()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0001", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "127.0.0.1"
	srv.RadiusAcctPort = pc.LocalAddr().(*net.UDPAddr).Port
	srv.DisableAuth = true

	// Corrupt accounting-outbox.json inside store.Dir() and replace with a directory so ensureOutbox fails loudly!
	corruptPath := filepath.Join(store.Dir(), "accounting-outbox.json")
	if err := os.MkdirAll(corruptPath, 0700); err != nil {
		t.Fatal(err)
	}

	// Create an active RADIUS session and disconnect it while Outbox is unavailable.
	sess, err := store.UpsertSessionMeta(db.Session{
		Username: "bob", IP: "198.18.10.6", MAC: "02:aa:bb:cc:dd:02", AuthSource: "radius",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.disconnectSessionWithCauseErr(&sess, true, radius.CauseUserRequest); err == nil {
		t.Fatal("expected disconnect error when Outbox is unavailable for Stop")
	}
	pendingStops, err := store.ListPendingStopSessions()
	if err != nil || len(pendingStops) != 1 {
		t.Fatalf("expected PendingStop retained while Outbox unavailable, got len=%d err=%v", len(pendingStops), err)
	}

	// Trigger Start, Interim-Update, Accounting-On while Outbox is unavailable.
	if err := srv.sendRadiusAccountingWithCauseErr("Start", "alice", "np-100", "198.18.10.5", "02:aa:bb:cc:dd:01", 0, 0, 0, 0); err == nil {
		t.Fatal("expected error when Outbox is unavailable for Start")
	}
	if err := srv.sendRadiusAccountingWithCauseErr("Interim-Update", "alice", "np-100", "198.18.10.5", "02:aa:bb:cc:dd:01", 100, 200, 60, 0); err == nil {
		t.Fatal("expected error when Outbox is unavailable for Interim-Update")
	}
	if err := srv.EmitAccountingOnOffErr("Accounting-On", 0); err == nil {
		t.Fatal("expected error when Outbox is unavailable for Accounting-On")
	}
	if got := srv.deferredAcctCount(); got != 3 {
		t.Fatalf("expected 3 deferred events buffered in memory, got %d", got)
	}
	time.Sleep(100 * time.Millisecond)
	if udpPackets.Load() != 0 {
		t.Fatalf("expected 0 direct UDP sends while Outbox unavailable, got %d", udpPackets.Load())
	}

	// GET /api/radius/outbox must return 503 with available=false and deferred_count=3.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil)
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when outbox unavailable, got %d body=%s", rec.Code, rec.Body.String())
	}
	var statusBody struct {
		Available     bool   `json:"available"`
		DeferredCount int    `json:"deferred_count"`
		LastError     string `json:"last_error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	if statusBody.Available || statusBody.DeferredCount != 3 || statusBody.LastError == "" {
		t.Fatalf("unexpected degraded outbox status: %+v", statusBody)
	}

	// Restore Outbox path -> next retry recovers all 3 deferred events + PendingStop into the persistent Outbox!
	if err := os.RemoveAll(corruptPath); err != nil {
		t.Fatal(err)
	}
	ob := srv.ensureOutbox()
	if ob == nil {
		t.Fatal("expected Outbox to recover after underlying failure cleared")
	}
	var delMu sync.Mutex
	var delivered []string
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		delMu.Lock()
		delivered = append(delivered, ev.StatusType)
		delMu.Unlock()
		return nil
	})
	srv.reconcilePendingStops()
	srv.ShutdownAccounting()
	srv.processAccountingOutbox()
	if got := srv.deferredAcctCount(); got != 0 {
		t.Fatalf("expected 0 deferred events after recovery, got %d", got)
	}
	if ps, err := store.ListPendingStopSessions(); err != nil || len(ps) != 0 {
		t.Fatalf("expected PendingStop cleared after Outbox recovery, got len=%d err=%v", len(ps), err)
	}
	delMu.Lock()
	gotDelivered := append([]string(nil), delivered...)
	delMu.Unlock()
	if len(gotDelivered) != 4 {
		t.Fatalf("expected all 4 events (3 deferred + 1 Stop) delivered after recovery, got %v", gotDelivered)
	}
	if ob.Status().TotalAcked != 4 {
		t.Fatalf("expected TotalAcked=4, got %d", ob.Status().TotalAcked)
	}
}

func TestFlushOutboxAsyncConcurrentWaitAndShutdown(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0002", t.TempDir())
	ob, err := radius.NewAccountingOutbox(store.Dir(), 64)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error {
		calls.Add(1)
		time.Sleep(time.Millisecond)
		return nil
	})
	srv.Outbox = ob

	var wg sync.WaitGroup
	// Spawn concurrent flush schedulers and WaitAccounting callers simultaneously.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				srv.flushOutboxAsync(ob)
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				srv.WaitAccounting()
			}
		}()
	}
	wg.Wait()
	srv.ShutdownAccounting()
	// After ShutdownAccounting, scheduling more flushes must be a clean no-op.
	srv.flushOutboxAsync(ob)
	srv.WaitAccounting()
}

func TestDeferredAccountingFlushRaceABC(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "abc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0003", t.TempDir())
	ob, err := radius.NewAccountingOutbox(store.Dir(), 64)
	if err != nil {
		t.Fatal(err)
	}
	srv.Outbox = ob

	evA := radius.AccountingEvent{ID: "ev-A", SessionID: "s-1", StatusType: "Start", Username: "u1", EventTime: 100}
	evB := radius.AccountingEvent{ID: "ev-B", SessionID: "s-2", StatusType: "Start", Username: "u2", EventTime: 101}
	evC := radius.AccountingEvent{ID: "ev-C", SessionID: "s-3", StatusType: "Start", Username: "u3", EventTime: 102}

	if err := srv.deferAccountingEvent(evA, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.deferAccountingEvent(evB, nil); err != nil {
		t.Fatal(err)
	}

	// Enqueue(A) succeeds, concurrently append C while flush is unlocked, then Enqueue(B) fails.
	var failB atomic.Bool
	failB.Store(true)
	srv.deferredEnqueueFn = func(target *radius.AccountingOutbox, ev radius.AccountingEvent) (bool, error) {
		if ev.ID == "ev-A" {
			_, e := target.Enqueue(ev)
			// Append C concurrently while flushDeferredAccounting does not hold outboxLifeMu.
			done := make(chan error, 1)
			go func() {
				done <- srv.deferAccountingEvent(evC, nil)
			}()
			if dErr := <-done; dErr != nil {
				return false, dErr
			}
			return true, e
		}
		if ev.ID == "ev-B" && failB.Load() {
			return false, os.ErrPermission
		}
		_, e := target.Enqueue(ev)
		return e == nil, e
	}

	if n := srv.flushDeferredAccounting(ob); n != 1 {
		t.Fatalf("expected 1 event (A) enqueued before B failed, got %d", n)
	}
	if got := srv.deferredAcctCount(); got != 2 {
		t.Fatalf("expected B and C retained after partial flush failure, got %d", got)
	}
	if st := ob.Status(); st.PendingCount != 1 {
		t.Fatalf("expected exactly 1 event (A) in persistent outbox, got %d", st.PendingCount)
	}

	// Verify exact remaining IDs are ev-B and ev-C (no lost C, no duplicate A).
	srv.outboxLifeMu.Lock()
	var ids []string
	for _, ev := range srv.deferredAcct {
		ids = append(ids, ev.ID)
	}
	srv.outboxLifeMu.Unlock()
	if len(ids) != 2 || ids[0] != "ev-B" || ids[1] != "ev-C" {
		t.Fatalf("expected remaining deferred IDs [ev-B ev-C], got %v", ids)
	}

	// Retry once Enqueue(B) succeeds: B and C both persist, leaving A, B, C exactly once each.
	failB.Store(false)
	srv.deferredEnqueueFn = nil
	if n := srv.flushDeferredAccounting(ob); n != 2 {
		t.Fatalf("expected 2 events (B, C) enqueued on retry, got %d", n)
	}
	if got := srv.deferredAcctCount(); got != 0 {
		t.Fatalf("expected empty deferred queue after recovery, got %d", got)
	}
	if st := ob.Status(); st.PendingCount != 3 || st.TotalEnqueued != 3 {
		t.Fatalf("expected 3 unique events persisted, got pending=%d total=%d", st.PendingCount, st.TotalEnqueued)
	}
}

func TestDeferredAccountingConcurrentFlushesAndOverflow(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "overflow.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0004", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true

	// Replace accounting-outbox.json with a directory so Outbox init fails cleanly.
	if err := os.MkdirAll(filepath.Join(store.Dir(), "accounting-outbox.json"), 0700); err != nil {
		t.Fatal(err)
	}

	// Fill bounded queue with non-evictable Start events.
	for i := 0; i < maxDeferredAcctEvents; i++ {
		ev := radius.AccountingEvent{
			ID:         "fill-" + string(rune('a'+(i%26))) + "-" + time.Now().Format("150405.000") + "-" + jsonInt(i),
			SessionID:  "sid-" + jsonInt(i),
			StatusType: "Start",
		}
		if err := srv.deferAccountingEvent(ev, nil); err != nil {
			t.Fatalf("unexpected reject at %d: %v", i, err)
		}
	}

	// Next Start and Accounting-On MUST be rejected loudly and NOT claimed buffered.
	if err := srv.sendRadiusAccountingWithCauseErr("Start", "overflowuser", "sid-over", "198.18.10.99", "02:aa:bb:cc:dd:99", 0, 0, 0, 0); err == nil {
		t.Fatal("expected error for rejected Start when deferred queue full")
	}
	if err := srv.EmitAccountingOnOffErr("Accounting-On", 0); err == nil {
		t.Fatal("expected error for rejected Accounting-On when deferred queue full")
	}
	if dropped := srv.deferredAcctDropped(); dropped != 2 {
		t.Fatalf("expected deferredDropped=2, got %d", dropped)
	}
	evs := srv.events.list(50, "radius")
	rejectedLogs := 0
	for _, e := range evs {
		if containsAll(e.Message, "REJECTED", "NOT buffered") {
			rejectedLogs++
		}
	}
	if rejectedLogs < 2 {
		t.Fatalf("expected explicit REJECTED/NOT buffered event logs, got %d", rejectedLogs)
	}

	// Restore Outbox and test concurrent flushes deliver every queued event exactly once.
	if err := os.RemoveAll(filepath.Join(store.Dir(), "accounting-outbox.json")); err != nil {
		t.Fatal(err)
	}
	ob := srv.ensureOutbox()
	if ob == nil {
		t.Fatal("expected outbox recovery")
	}
	var wg sync.WaitGroup
	totalFlushed := atomic.Int64{}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			totalFlushed.Add(int64(srv.flushDeferredAccounting(ob)))
		}()
	}
	wg.Wait()
	if int(totalFlushed.Load()) != maxDeferredAcctEvents {
		t.Fatalf("expected exactly %d flushed across concurrent callers, got %d", maxDeferredAcctEvents, totalFlushed.Load())
	}
	if st := ob.Status(); st.PendingCount != maxDeferredAcctEvents || st.TotalEnqueued != uint64(maxDeferredAcctEvents) {
		t.Fatalf("expected %d unique events in outbox, got pending=%d total=%d", maxDeferredAcctEvents, st.PendingCount, st.TotalEnqueued)
	}
}

func TestShutdownAccountingWithTimeoutAndSyncAcctOff(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "shut.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0005", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "127.0.0.1"

	ob, err := radius.NewAccountingOutbox(store.Dir(), 32)
	if err != nil {
		t.Fatal(err)
	}
	srv.Outbox = ob
	_, _ = ob.Enqueue(radius.AccountingEvent{ID: "pre-1", SessionID: "s-1", StatusType: "Start", EventTime: 1})

	started := make(chan struct{})
	release := make(chan struct{})
	var acctOffDelivered atomic.Bool
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		if ev.ID == "pre-1" {
			close(started)
			<-release
		}
		if ev.StatusType == "Accounting-Off" {
			acctOffDelivered.Store(true)
		}
		return nil
	})

	srv.flushOutboxAsync(ob)
	<-started

	// Timeout returns error while flush is blocked, and permanently closes the gate.
	if err := srv.ShutdownAccountingWithTimeout(50 * time.Millisecond); err == nil {
		t.Fatal("expected timeout while async flush is blocked")
	}
	// New async flush MUST be refused after gate closed.
	srv.flushOutboxAsync(ob)

	// Unblock active flush and finish waiting cleanly.
	close(release)
	if err := srv.ShutdownAccountingWithTimeout(2 * time.Second); err != nil {
		t.Fatalf("expected clean shutdown after flush unblocked: %v", err)
	}
	// Synchronous Accounting-Off must still succeed after the async flush gate is closed.
	if err := srv.EmitAccountingOnOffErr("Accounting-Off", 6); err != nil {
		t.Fatalf("expected synchronous Accounting-Off after ShutdownAccounting, got %v", err)
	}
	if !acctOffDelivered.Load() {
		t.Fatal("expected Accounting-Off delivered synchronously after shutdown")
	}
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !containsSubstr(s, sub) {
			return false
		}
	}
	return true
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
