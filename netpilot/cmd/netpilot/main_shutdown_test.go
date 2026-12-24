package main

import (
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netpilot/internal/db"
	"netpilot/internal/portal"
	"netpilot/internal/radius"
)

func TestRunShutdownOrderAndAccountingGate(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "daemon-shut.db"))
	if err != nil {
		t.Fatal(err)
	}
	srv := portal.NewServer(store, []string{"br-lan"}, "strong-secret-shut-01", t.TempDir())
	srv.Mode = "captive_portal"
	srv.RadiusMode = "external"
	srv.RadiusAcctOnOff = true
	srv.RadiusServer = "127.0.0.1"

	ob, err := radius.NewAccountingOutbox(store.Dir(), 32)
	if err != nil {
		t.Fatal(err)
	}
	srv.Outbox = ob

	var mu sync.Mutex
	var order []string
	record := func(step string) {
		mu.Lock()
		order = append(order, step)
		mu.Unlock()
	}

	var flushFinished atomic.Bool
	var acctOffSent atomic.Bool
	ob.SetSendFunc(func(_ radius.ClientConfig, ev radius.AccountingEvent) error {
		if ev.ID == "async-1" {
			time.Sleep(40 * time.Millisecond)
			flushFinished.Store(true)
			record("async-flush-done")
		}
		if ev.StatusType == "Accounting-Off" {
			acctOffSent.Store(true)
		}
		return nil
	})
	_, _ = ob.Enqueue(radius.AccountingEvent{ID: "async-1", SessionID: "s-1", StatusType: "Start", EventTime: 1})
	srv.EmitAccountingOnOff("Accounting-On", 0)
	if !flushFinished.Load() {
		t.Fatal("expected initial async-1 flush finished during Accounting-On drain")
	}

	// Reset order and test full shutdownDeps sequence.
	mu.Lock()
	order = nil
	mu.Unlock()
	acctOffSent.Store(false)

	runShutdown(shutdownDeps{
		cancel:  func() { record("cancel") },
		stopEnf: func() { record("stop-enforcer") },
		shutAcct: func(to time.Duration) error {
			record("shutdown-accounting")
			return srv.ShutdownAccountingWithTimeout(to)
		},
		acctOff:    func() { record("accounting-off"); srv.EmitAccountingOnOff("Accounting-Off", 6) },
		cleanupNet: func() { record("cleanup-net") },
		closeStore: func() error { record("close-store"); return store.Close() },
	})

	want := []string{"cancel", "stop-enforcer", "shutdown-accounting", "accounting-off", "cleanup-net", "close-store"}
	mu.Lock()
	got := append([]string(nil), order...)
	mu.Unlock()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shutdown order mismatch:\n got: %v\nwant: %v", got, want)
	}
	if !acctOffSent.Load() {
		t.Fatal("expected Accounting-Off emitted synchronously during shutdown after closing async gate")
	}
}
