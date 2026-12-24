package radius

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAccountingOutboxPersistenceFIFOAndRecovery(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	ob, err := NewAccountingOutbox(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	ob.nowFn = func() time.Time { return now }

	// Enqueue Start then Stop for same session + Start for second session.
	if _, err := ob.Enqueue(AccountingEvent{StatusType: "Start", Username: "alice", SessionID: "sid-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ob.Enqueue(AccountingEvent{StatusType: "Stop", Username: "alice", SessionID: "sid-1", BytesIn: 5 * 1024 * 1024 * 1024, BytesOut: 1024}); err != nil {
		t.Fatal(err)
	}
	if _, err := ob.Enqueue(AccountingEvent{StatusType: "Start", Username: "bob", SessionID: "sid-2"}); err != nil {
		t.Fatal(err)
	}

	// Simulate outage: sid-1 Start fails, so sid-1 Stop MUST NOT overtake it (FIFO).
	// sid-2 Start MUST still be delivered independently!
	var sent []string
	ob.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		sent = append(sent, ev.SessionID+":"+ev.StatusType)
		if ev.SessionID == "sid-1" {
			return errors.New("udp timeout")
		}
		return nil
	})
	deliv, failed, err := ob.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "s"}, 10)
	if err != nil || deliv != 1 || failed != 1 {
		t.Fatalf("expected deliv=1 failed=1 err=nil, got %d/%d err=%v sent=%v", deliv, failed, err, sent)
	}
	if strings.Join(sent, ",") != "sid-1:Start,sid-2:Start" {
		t.Fatalf("FIFO violated: sent=%v", sent)
	}

	// Simulate process restart by reopening from disk.
	ob2, err := NewAccountingOutbox(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if st := ob2.Status(); st.PendingCount != 2 || st.TotalAcked != 1 {
		t.Fatalf("restart recovery mismatch: %+v", st)
	}

	// Before backoff expires, nothing is retried.
	ob2.nowFn = func() time.Time { return now.Add(500 * time.Millisecond) }
	ob2.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		t.Fatalf("unexpected early retry for %s", ev.SessionID)
		return nil
	})
	if d, f, _ := ob2.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "s"}, 10); d != 0 || f != 0 {
		t.Fatalf("expected 0/0 before backoff, got %d/%d", d, f)
	}

	// After backoff (2s), server recovers -> Start then Stop delivered in order.
	var recovered []string
	ob2.nowFn = func() time.Time { return now.Add(3 * time.Second) }
	ob2.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		recovered = append(recovered, ev.SessionID+":"+ev.StatusType)
		return nil
	})
	if d, f, err := ob2.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "s"}, 10); err != nil || d != 2 || f != 0 {
		t.Fatalf("recovery failed: %d/%d err=%v", d, f, err)
	}
	if strings.Join(recovered, ",") != "sid-1:Start,sid-1:Stop" {
		t.Fatalf("expected Start,Stop after recovery, got %v", recovered)
	}
	if st := ob2.Status(); st.PendingCount != 0 || st.TotalAcked != 3 || st.TotalRetries != 1 {
		t.Fatalf("unexpected final status: %+v", st)
	}
}

func TestAccountingOutboxCoalesceOverflowAndCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 2)
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate Interim-Update coalesces to latest bytes without filling queue.
	_, _ = ob.Enqueue(AccountingEvent{StatusType: "Interim-Update", Username: "u", SessionID: "s1", BytesIn: 100})
	_, _ = ob.Enqueue(AccountingEvent{StatusType: "Interim-Update", Username: "u", SessionID: "s1", BytesIn: 250})
	if st := ob.Status(); st.PendingCount != 1 {
		t.Fatalf("expected coalesced pending=1, got %d", st.PendingCount)
	}
	// Fill slot 2 with Stop; slot 3 must fail loudly and increment OverflowCount.
	_, _ = ob.Enqueue(AccountingEvent{StatusType: "Stop", Username: "u", SessionID: "s1"})
	if _, err := ob.Enqueue(AccountingEvent{StatusType: "Start", Username: "u2", SessionID: "s2"}); err == nil {
		t.Fatal("expected overflow error when queue is full")
	}
	if st := ob.Status(); st.OverflowCount != 1 {
		t.Fatalf("expected overflow_count=1, got %d", st.OverflowCount)
	}

	// Corrupt file is preserved with .corrupt.<unix> backup rather than silently discarded.
	cDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cDir, outboxFileName), []byte("{corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	obC, err := NewAccountingOutbox(cDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if st := obC.Status(); st.CorruptBackups != 1 || st.PendingCount != 0 {
		t.Fatalf("expected corrupt backup recorded, got %+v", st)
	}
	matches, _ := filepath.Glob(filepath.Join(cDir, outboxFileName+".corrupt.*"))
	if len(matches) != 1 {
		t.Fatalf("expected preserved corrupt backup file, got %v", matches)
	}
}

func TestTotalBytesFromGigawordsAndAccountingOnOff(t *testing.T) {
	// 5 GiB = 1 * 4294967296 + 1073741824 = 5368709120
	if got := TotalBytesFromGigawords(1073741824, 1); got != 5368709120 {
		t.Fatalf("got %d want 5368709120", got)
	}
	// > 8 GiB
	if got := TotalBytesFromGigawords(42, 2); got != 2*4294967296+42 {
		t.Fatalf("got %d want %d", got, uint64(2*4294967296+42))
	}
}

func TestOutboxNonBlockingEnqueueAndStatusDuringBlockedSend(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ob.Enqueue(AccountingEvent{StatusType: "Start", Username: "u1", SessionID: "s1"}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	ob.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		if ev.SessionID == "s1" {
			close(entered)
			<-release
		}
		return nil
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, _ = ob.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "strong-secret-0001"}, 8)
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("ProcessDue did not enter sendFn in time")
	}

	// Enqueue and Status MUST complete promptly while sendFn is blocked.
	enqDone := make(chan error, 1)
	go func() {
		_, e := ob.Enqueue(AccountingEvent{StatusType: "Start", Username: "u2", SessionID: "s2"})
		enqDone <- e
	}()
	select {
	case e := <-enqDone:
		if e != nil {
			t.Fatalf("Enqueue failed while blocked: %v", e)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("Enqueue blocked while sendFn was in flight")
	}

	stDone := make(chan OutboxStatus, 1)
	go func() {
		stDone <- ob.Status()
	}()
	select {
	case st := <-stDone:
		if st.PendingCount != 2 {
			t.Fatalf("expected pending=2 during blocked send, got %+v", st)
		}
	case <-time.After(1 * time.Second):
		close(release)
		t.Fatal("Status blocked while sendFn was in flight")
	}

	close(release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("ProcessDue did not finish after releasing sendFn")
	}
	if st := ob.Status(); st.PendingCount != 0 || st.TotalAcked != 2 {
		t.Fatalf("expected 0 pending / 2 acked, got %+v", st)
	}
}

func TestOutboxConcurrentInstancesNoLostEvents(t *testing.T) {
	dir := t.TempDir()
	obA, err := NewAccountingOutbox(dir, 64)
	if err != nil {
		t.Fatal(err)
	}
	obB, err := NewAccountingOutbox(dir, 64)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 2)
	go func() {
		for i := 0; i < 15; i++ {
			if _, e := obA.Enqueue(AccountingEvent{
				StatusType: "Start",
				SessionID:  "a-" + string(rune('a'+i)),
				Username:   "alice",
			}); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	go func() {
		for i := 0; i < 15; i++ {
			if _, e := obB.Enqueue(AccountingEvent{
				StatusType: "Start",
				SessionID:  "b-" + string(rune('a'+i)),
				Username:   "bob",
			}); e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()

	for i := 0; i < 2; i++ {
		if e := <-done; e != nil {
			t.Fatalf("concurrent enqueue failed: %v", e)
		}
	}

	reloaded, err := NewAccountingOutbox(dir, 64)
	if err != nil {
		t.Fatal(err)
	}
	if st := reloaded.Status(); st.PendingCount != 30 {
		t.Fatalf("lost events across concurrent outbox instances: pending=%d want=30", st.PendingCount)
	}
}

func TestOutboxInFlightInterimNotDeletedWhenReplaced(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	first, err := ob.Enqueue(AccountingEvent{
		StatusType: "Interim-Update",
		SessionID:  "sid-int",
		Username:   "alice",
		BytesIn:    100,
	})
	if err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	ob.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		if ev.ID == first.ID {
			close(entered)
			<-release
		}
		return nil
	})

	procDone := make(chan struct{})
	go func() {
		defer close(procDone)
		_, _, _ = ob.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "strong-secret-0001"}, 1)
	}()

	<-entered
	// Replace the in-flight Interim-Update with a newer snapshot (new Event ID).
	newer, err := ob.Enqueue(AccountingEvent{
		StatusType: "Interim-Update",
		SessionID:  "sid-int",
		Username:   "alice",
		BytesIn:    9999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if newer.ID == first.ID {
		t.Fatal("expected coalesced Interim-Update to receive a distinct event ID")
	}
	close(release)
	<-procDone

	// The newer Interim-Update MUST remain queued (not deleted when the older in-flight send completed).
	reloaded, err := NewAccountingOutbox(dir, 16)
	if err != nil {
		t.Fatal(err)
	}
	st := reloaded.Status()
	if st.PendingCount != 1 {
		t.Fatalf("newer coalesced Interim-Update was erroneously deleted: %+v", st)
	}
	var gotBytes int64
	reloaded.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		gotBytes = ev.BytesIn
		return nil
	})
	_, _, _ = reloaded.ProcessDue(ClientConfig{Server: "127.0.0.1", Secret: "strong-secret-0001"}, 4)
	if gotBytes != 9999 {
		t.Fatalf("expected surviving Interim-Update bytes=9999, got %d", gotBytes)
	}
}

func TestOutboxIdempotentEventIDAndCorruptHandling(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	// Enqueue same explicit EventID twice -> idempotent, only 1 queued event.
	ev1, err := ob.Enqueue(AccountingEvent{ID: "stop-sid1-42", StatusType: "Stop", SessionID: "sid1", Username: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	ev2, err := ob.Enqueue(AccountingEvent{ID: "stop-sid1-42", StatusType: "Stop", SessionID: "sid1", Username: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if ev1.ID != ev2.ID || ob.Status().PendingCount != 1 {
		t.Fatalf("expected idempotent enqueue with 1 pending event, got %+v / %+v / %+v", ev1, ev2, ob.Status())
	}

	// Non-ENOENT filesystem error (directory where file expected) MUST return an error, NOT look empty.
	badDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(badDir, outboxFileName), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAccountingOutbox(badDir, 8); err == nil {
		t.Fatal("expected error when accounting-outbox.json is unreadable directory")
	}

	// Multiple corrupt loads produce collision-free backup files.
	cDir := t.TempDir()
	outboxPath := filepath.Join(cDir, outboxFileName)
	if err := os.WriteFile(outboxPath, []byte("{bad1"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAccountingOutbox(cDir, 8); err != nil {
		t.Fatalf("1st corrupt load failed: %v", err)
	}
	if err := os.WriteFile(outboxPath, []byte("{bad2"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewAccountingOutbox(cDir, 8); err != nil {
		t.Fatalf("2nd corrupt load failed: %v", err)
	}
	matches, _ := filepath.Glob(filepath.Join(cDir, outboxFileName+".corrupt.*"))
	if len(matches) != 2 {
		t.Fatalf("expected 2 distinct corrupt backup files, got %v", matches)
	}
}
