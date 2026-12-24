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
