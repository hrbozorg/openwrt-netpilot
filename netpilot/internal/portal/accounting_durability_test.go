package portal

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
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

func TestDeferredDroppedCountsEvictionAndRejectionAndAPI(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "dropped.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "strong-secret-0006", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.DisableAuth = true

	// Make Outbox unavailable so /api/radius/outbox returns 503 with deferred_dropped.
	if err := os.MkdirAll(filepath.Join(store.Dir(), "accounting-outbox.json"), 0700); err != nil {
		t.Fatal(err)
	}

	// Fill queue with 255 Start events + 1 Interim-Update.
	for i := 0; i < maxDeferredAcctEvents-1; i++ {
		if err := srv.deferAccountingEvent(radius.AccountingEvent{
			ID: "st-" + jsonInt(i), SessionID: "sid-" + jsonInt(i), StatusType: "Start",
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.deferAccountingEvent(radius.AccountingEvent{
		ID: "iu-evict", SessionID: "sid-iu", StatusType: "Interim-Update",
	}, nil); err != nil {
		t.Fatal(err)
	}
	if srv.deferredAcctDropped() != 0 {
		t.Fatalf("expected 0 dropped before overflow, got %d", srv.deferredAcctDropped())
	}

	// 1. Incoming Start evicts the Interim-Update -> Start accepted, deferred_dropped becomes 1.
	if err := srv.deferAccountingEvent(radius.AccountingEvent{
		ID: "st-accept", SessionID: "sid-accept", StatusType: "Start",
	}, nil); err != nil {
		t.Fatalf("expected incoming Start to be accepted by evicting Interim-Update, got %v", err)
	}
	if got := srv.deferredAcctDropped(); got != 1 {
		t.Fatalf("expected deferredDropped=1 after eviction, got %d", got)
	}
	if got := srv.deferredAcctCount(); got != maxDeferredAcctEvents {
		t.Fatalf("expected queue still full (%d), got %d", maxDeferredAcctEvents, got)
	}

	// 2. Now no Interim-Update exists -> next incoming Start is rejected, deferred_dropped becomes 2.
	if err := srv.deferAccountingEvent(radius.AccountingEvent{
		ID: "st-reject", SessionID: "sid-reject", StatusType: "Start",
	}, nil); err == nil {
		t.Fatal("expected rejection when queue is full with no evictable Interim-Update")
	}
	if got := srv.deferredAcctDropped(); got != 2 {
		t.Fatalf("expected deferredDropped=2 after rejection, got %d", got)
	}

	// 3. GET /api/radius/outbox (503) reports deferred_dropped=2.
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
	var degraded struct {
		Available       bool  `json:"available"`
		DeferredCount   int   `json:"deferred_count"`
		DeferredDropped int64 `json:"deferred_dropped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &degraded); err != nil {
		t.Fatal(err)
	}
	if degraded.Available || degraded.DeferredCount != maxDeferredAcctEvents || degraded.DeferredDropped != 2 {
		t.Fatalf("unexpected 503 outbox status: %+v", degraded)
	}

	// 4. Concurrent flush + enqueue preserves exact deferred_dropped and delivers all queued events.
	if err := os.RemoveAll(filepath.Join(store.Dir(), "accounting-outbox.json")); err != nil {
		t.Fatal(err)
	}
	ob := srv.ensureOutbox()
	if ob == nil {
		t.Fatal("expected outbox recovery")
	}
	var wg sync.WaitGroup
	flushed := atomic.Int64{}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			flushed.Add(int64(srv.flushDeferredAccounting(ob)))
		}()
	}
	wg.Wait()
	if int(flushed.Load()) != maxDeferredAcctEvents {
		t.Fatalf("expected %d flushed, got %d", maxDeferredAcctEvents, flushed.Load())
	}

	// 5. GET /api/radius/outbox (200) still reports deferred_dropped=2.
	rec2 := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	var healthy struct {
		Available       bool  `json:"available"`
		DeferredDropped int64 `json:"deferred_dropped"`
		PendingCount    int   `json:"pending_count"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &healthy); err != nil {
		t.Fatal(err)
	}
	if !healthy.Available || healthy.DeferredDropped != 2 || healthy.PendingCount != maxDeferredAcctEvents {
		t.Fatalf("unexpected 200 outbox status: %+v", healthy)
	}
}

func BenchmarkFlushDeferredAccounting(b *testing.B) {
	b.Run("batch_enqueue", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			b.StopTimer()
			store, err := db.Open(filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			srv := NewServer(store, []string{"br-lan"}, "bench-secret-0001", b.TempDir())
			ob, err := radius.NewAccountingOutbox(store.Dir(), 512)
			if err != nil {
				b.Fatal(err)
			}
			for i := 0; i < maxDeferredAcctEvents; i++ {
				_ = srv.deferAccountingEvent(radius.AccountingEvent{
					ID: "b-" + jsonInt(i), SessionID: "s-" + jsonInt(i), StatusType: "Start", EventTime: int64(i + 1),
				}, nil)
			}
			b.StartTimer()
			if got := srv.flushDeferredAccounting(ob); got != maxDeferredAcctEvents {
				b.Fatalf("flushed %d want %d", got, maxDeferredAcctEvents)
			}
			b.StopTimer()
			_ = store.Close()
		}
	})

	b.Run("single_enqueue_loop", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			b.StopTimer()
			store, err := db.Open(filepath.Join(b.TempDir(), "bench-single.db"))
			if err != nil {
				b.Fatal(err)
			}
			srv := NewServer(store, []string{"br-lan"}, "bench-secret-0002", b.TempDir())
			ob, err := radius.NewAccountingOutbox(store.Dir(), 512)
			if err != nil {
				b.Fatal(err)
			}
			srv.deferredEnqueueFn = func(target *radius.AccountingOutbox, ev radius.AccountingEvent) (bool, error) {
				_, e := target.Enqueue(ev)
				return e == nil, e
			}
			for i := 0; i < maxDeferredAcctEvents; i++ {
				_ = srv.deferAccountingEvent(radius.AccountingEvent{
					ID: "s-" + jsonInt(i), SessionID: "s-" + jsonInt(i), StatusType: "Start", EventTime: int64(i + 1),
				}, nil)
			}
			b.StartTimer()
			if got := srv.flushDeferredAccounting(ob); got != maxDeferredAcctEvents {
				b.Fatalf("flushed %d want %d", got, maxDeferredAcctEvents)
			}
			b.StopTimer()
			_ = store.Close()
		}
	})
}

func TestAccountingOffDeliveryAndFailureSemantics(t *testing.T) {
	t.Run("server_unreachable_reports_persisted_pending_delivery", func(t *testing.T) {
		store, err := db.Open(filepath.Join(t.TempDir(), "acctoff-unreach.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		srv := NewServer(store, []string{"br-lan"}, "strong-acctoff-secret-1", t.TempDir())
		srv.Mode = "captive_portal"
		srv.RadiusMode = "external"
		srv.RadiusAcctOnOff = true
		srv.RadiusServer = "127.0.0.1"
		ob, err := radius.NewAccountingOutbox(store.Dir(), 32)
		if err != nil {
			t.Fatal(err)
		}
		ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error {
			return os.ErrDeadlineExceeded
		})
		srv.Outbox = ob

		rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, time.Second)
		if rep.Status != AcctOffPersistedPendingDelivery || rep.EventID == "" || rep.Err == nil {
			t.Fatalf("expected persisted_pending_delivery, got %+v", rep)
		}
		if !ob.ContainsEvent(rep.EventID) {
			t.Fatalf("expected Accounting-Off event %s persisted in outbox", rep.EventID)
		}
		if err := srv.EmitAccountingOnOffErr("Accounting-Off", 6); err == nil {
			t.Fatal("EmitAccountingOnOffErr must NOT return nil when event is only pending delivery")
		}
	})

	t.Run("outbox_unavailable_at_shutdown_reports_persist_failed", func(t *testing.T) {
		store, err := db.Open(filepath.Join(t.TempDir(), "acctoff-noob.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if err := os.MkdirAll(filepath.Join(store.Dir(), "accounting-outbox.json"), 0700); err != nil {
			t.Fatal(err)
		}
		srv := NewServer(store, []string{"br-lan"}, "strong-acctoff-secret-2", t.TempDir())
		srv.Mode = "captive_portal"
		srv.RadiusMode = "external"
		srv.RadiusAcctOnOff = true

		rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, time.Second)
		if rep.Status != AcctOffPersistFailed || rep.Err == nil {
			t.Fatalf("expected persist_failed when outbox unavailable, got %+v", rep)
		}
		if srv.deferredAcctCount() != 0 {
			t.Fatalf("Accounting-Off must not be silently placed only in volatile deferred queue, got %d", srv.deferredAcctCount())
		}
	})

	t.Run("outbox_full_at_shutdown_reports_persist_failed", func(t *testing.T) {
		store, err := db.Open(filepath.Join(t.TempDir(), "acctoff-full.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		ob, err := radius.NewAccountingOutbox(store.Dir(), 2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = ob.Enqueue(radius.AccountingEvent{ID: "f1", SessionID: "s1", StatusType: "Start", EventTime: 1})
		_, _ = ob.Enqueue(radius.AccountingEvent{ID: "f2", SessionID: "s2", StatusType: "Start", EventTime: 2})

		srv := NewServer(store, []string{"br-lan"}, "strong-acctoff-secret-3", t.TempDir())
		srv.Mode = "captive_portal"
		srv.RadiusMode = "external"
		srv.RadiusAcctOnOff = true
		srv.Outbox = ob

		rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, time.Second)
		if rep.Status != AcctOffPersistFailed || rep.Err == nil {
			t.Fatalf("expected persist_failed when outbox full, got %+v", rep)
		}
		if ob.Status().OverflowCount != 1 {
			t.Fatalf("expected OverflowCount=1, got %d", ob.Status().OverflowCount)
		}
	})

	t.Run("dir_lock_held_bounds_accounting_off_and_reports_persist_failed", func(t *testing.T) {
		store, err := db.Open(filepath.Join(t.TempDir(), "acctoff-lock.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		ob, err := radius.NewAccountingOutbox(store.Dir(), 16)
		if err != nil {
			t.Fatal(err)
		}
		srv := NewServer(store, []string{"br-lan"}, "strong-acctoff-secret-4", t.TempDir())
		srv.Mode = "captive_portal"
		srv.RadiusMode = "external"
		srv.RadiusAcctOnOff = true
		srv.Outbox = ob

		locked := make(chan struct{})
		release := make(chan struct{})
		defer close(release)
		go func() {
			_ = db.WithDirLock(store.Dir(), ".accounting-outbox.lock", func() error {
				close(locked)
				<-release
				return nil
			})
		}()
		<-locked

		start := time.Now()
		rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, 80*time.Millisecond)
		if rep.Status != AcctOffPersistFailed || rep.Err == nil {
			t.Fatalf("expected persist_failed when dir lock timed out, got %+v", rep)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("EmitAccountingOnOffReport exceeded budget while dir lock held: %s", elapsed)
		}
	})
}

func TestBackupAccountingSnapshotConsistency(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "bkp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ob, err := radius.NewAccountingOutbox(store.Dir(), 512)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(store, []string{"br-lan"}, "strong-bkp-secret-01", t.TempDir())
	srv.Outbox = ob
	srv.DisableAuth = true

	var wg sync.WaitGroup
	stopCh := make(chan struct{})
	// Concurrent writer continuously advancing outbox generations.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			_, _ = ob.Enqueue(radius.AccountingEvent{
				ID: "bk-" + jsonInt(i), SessionID: "s-" + jsonInt(i%4), StatusType: "Start", EventTime: int64(i + 1),
			})
		}
		close(stopCh)
	}()

	// Repeatedly capture backups concurrently and verify each archive has consistent generations.
	checked := 0
	for {
		select {
		case <-stopCh:
			wg.Wait()
			if checked == 0 {
				t.Fatal("expected at least one backup checked")
			}
			return
		default:
		}
		rec := httptest.NewRecorder()
		srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("backup failed: %d %s", rec.Code, rec.Body.String())
		}
		gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(gr)
		files := map[string][]byte{}
		for {
			hdr, tErr := tr.Next()
			if tErr == io.EOF {
				break
			}
			if tErr != nil {
				t.Fatal(tErr)
			}
			data, _ := io.ReadAll(tr)
			files[hdr.Name] = data
		}
		_ = gr.Close()

		// If accounting-txn.json is absent, state.TotalEnqueued must satisfy >= TotalAcked + len(events).
		if _, hasTxn := files["accounting-txn.json"]; !hasTxn {
			if eb, ok := files["accounting-outbox.json"]; ok {
				if sb, ok2 := files["accounting-state.json"]; ok2 {
					var evs []radius.AccountingEvent
					var st radius.AccountingState
					if err := json.Unmarshal(eb, &evs); err != nil {
						t.Fatal(err)
					}
					if err := json.Unmarshal(sb, &st); err != nil {
						t.Fatal(err)
					}
					if st.TotalEnqueued < st.TotalAcked+uint64(len(evs)) {
						t.Fatalf("inconsistent backup snapshot: total_enqueued=%d total_acked=%d pending=%d",
							st.TotalEnqueued, st.TotalAcked, len(evs))
					}
					checked++
				}
			}
		} else {
			checked++
		}
	}
}

func TestQuarantinedOutboxAndBackupEndpointsFailClosed(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "quar.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Create valid legacy outbox then corrupt the transaction journal.
	ob, err := radius.NewAccountingOutbox(store.Dir(), 16)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ob.Enqueue(radius.AccountingEvent{ID: "q-seed", SessionID: "s1", StatusType: "Start", EventTime: 1}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir(), "accounting-txn.json"), []byte("{bad-json"), 0600); err != nil {
		t.Fatal(err)
	}
	// Opening fails closed and writes accounting-txn.quarantine.json.
	if _, err := radius.NewAccountingOutbox(store.Dir(), 16); err == nil {
		t.Fatal("expected NewAccountingOutbox to fail closed on corrupt journal")
	}

	srv := NewServer(store, []string{"br-lan"}, "strong-quar-secret-01", t.TempDir())
	srv.Outbox = ob
	srv.DisableAuth = true

	// GET /api/radius/outbox must return 503 with quarantined=true.
	rec1 := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil))
	if rec1.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for quarantined outbox, got %d body=%s", rec1.Code, rec1.Body.String())
	}
	var outboxResp struct {
		Available        bool   `json:"available"`
		Quarantined      bool   `json:"quarantined"`
		QuarantineReason string `json:"quarantine_reason"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &outboxResp); err != nil {
		t.Fatal(err)
	}
	if outboxResp.Available || !outboxResp.Quarantined || outboxResp.QuarantineReason == "" {
		t.Fatalf("unexpected quarantined outbox payload: %+v", outboxResp)
	}

	// GET /api/backup must refuse with 409 Conflict instead of exporting stale queue/state.
	rec2 := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for backup when outbox quarantined, got %d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestAccountingOffSharedDeadlineSkipsPostExpiryWork(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "exp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ob, err := radius.NewAccountingOutbox(store.Dir(), 16)
	if err != nil {
		t.Fatal(err)
	}
	var sendCalls atomic.Int64
	ob.SetSendFunc(func(_ radius.ClientConfig, _ radius.AccountingEvent) error {
		sendCalls.Add(1)
		return nil
	})
	srv := NewServer(store, []string{"br-lan"}, "strong-exp-secret-01", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "198.51.100.10" // non-loopback without explicit NAS IP
	srv.Outbox = ob

	// With the dir lock held past the tiny shared timeout, Accounting-Off must abort before
	// attempting DNS/NAS-IP resolution or UDP send.
	locked := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		_ = db.WithDirLock(store.Dir(), ".accounting-outbox.lock", func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked

	rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, 40*time.Millisecond)
	if rep.Status != AcctOffPersistFailed || rep.Err == nil {
		t.Fatalf("expected persist_failed on expired shared deadline, got %+v", rep)
	}
	if sendCalls.Load() != 0 {
		t.Fatalf("expected 0 UDP send attempts after deadline expired, got %d", sendCalls.Load())
	}
}

func TestColdStartQuarantinedOutboxAPIReportsQuarantined(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "cold-quar.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Seed a corrupt journal and durable quarantine marker BEFORE creating the Server.
	if err := os.WriteFile(filepath.Join(store.Dir(), "accounting-txn.json"), []byte("{cold-corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := radius.NewAccountingOutbox(store.Dir(), 16); err == nil {
		t.Fatal("expected initial NewAccountingOutbox to fail closed")
	}

	// Keep srv.Outbox strictly nil to exercise the real cold-start failure path.
	srv := NewServer(store, []string{"br-lan"}, "strong-cold-secret-01", t.TempDir())
	srv.DisableAuth = true
	if srv.Outbox != nil {
		t.Fatal("expected srv.Outbox to start nil")
	}

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/radius/outbox", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on cold-start quarantined outbox, got %d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if avail, _ := resp["available"].(bool); avail {
		t.Fatalf("expected available=false, got %v", resp)
	}
	if q, _ := resp["quarantined"].(bool); !q {
		t.Fatalf("expected quarantined=true on cold-start failure, got %v", resp)
	}
	if reason, _ := resp["quarantine_reason"].(string); reason == "" {
		t.Fatalf("expected non-empty quarantine_reason, got %v", resp)
	}
	if _, hasPending := resp["pending_count"]; hasPending {
		t.Fatalf("quarantined cold-start response must NOT advertise pending_count, got %v", resp)
	}
}

func TestEmitAccountingOffUninitializedOutboxHonorsDeadline(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "init-dl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Hold the Outbox dir lock while srv.Outbox is nil.
	locked := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	go func() {
		_ = db.WithDirLock(store.Dir(), ".accounting-outbox.lock", func() error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked

	srv := NewServer(store, []string{"br-lan"}, "strong-initdl-secret-1", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "198.51.100.20"
	// srv.Outbox intentionally nil!

	start := time.Now()
	rep := srv.EmitAccountingOnOffReport("Accounting-Off", 6, 80*time.Millisecond)
	if rep.Status != AcctOffPersistFailed || rep.Err == nil {
		t.Fatalf("expected persist_failed when uninitialized outbox lock times out, got %+v", rep)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("EmitAccountingOnOffReport exceeded deadline during outbox init: %s", elapsed)
	}
	if srv.Outbox != nil {
		t.Fatal("expected srv.Outbox to remain nil after timed-out init")
	}
}
