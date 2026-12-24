package radius

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOutboxTxnJournalFaultInjectionAndRecovery(t *testing.T) {
	t.Run("txn_write_fails_leaves_both_files_untouched", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.Enqueue(AccountingEvent{ID: "base-1", SessionID: "s1", StatusType: "Start", EventTime: 1}); err != nil {
			t.Fatal(err)
		}
		ob.saveHookFn = func(stage, name string) error {
			if stage == "write" && name == outboxTxnFileName {
				return errors.New("injected txn write error")
			}
			return nil
		}
		saved, err := ob.EnqueueBatch([]AccountingEvent{
			{ID: "fail-1", SessionID: "s2", StatusType: "Start", EventTime: 2},
		})
		if err == nil || len(saved) != 0 {
			t.Fatalf("expected (nil, err) when txn write fails, got saved=%+v err=%v", saved, err)
		}
		ob.saveHookFn = nil

		re, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if st := re.Status(); st.PendingCount != 1 || st.TotalEnqueued != 1 {
			t.Fatalf("expected base state unchanged after pre-commit failure, got %+v", st)
		}
	})

	for _, tc := range []struct {
		name      string
		failStage string
		failName  string
	}{
		{"events_rename_ok_state_temp_write_fails", "write", outboxStateFileName},
		{"events_rename_ok_state_rename_fails", "rename", outboxStateFileName},
		{"txn_remove_fails_after_materialize", "remove", outboxTxnFileName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ob, err := NewAccountingOutbox(dir, 16)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ob.Enqueue(AccountingEvent{ID: "e-init", SessionID: "s1", StatusType: "Start", EventTime: 1}); err != nil {
				t.Fatal(err)
			}
			ob.saveHookFn = func(stage, name string) error {
				if stage == tc.failStage && name == tc.failName {
					return errors.New("injected " + stage + " failure on " + name)
				}
				return nil
			}
			saved, err := ob.EnqueueBatch([]AccountingEvent{
				{ID: "e-2", SessionID: "s1", StatusType: "Interim-Update", BytesIn: 512, EventTime: 2},
				{ID: "e-3", SessionID: "s2", StatusType: "Start", EventTime: 3},
			})
			if len(saved) != 2 {
				t.Fatalf("committed txn MUST report confirmed events even if materialize/remove fails, got saved=%+v err=%v", saved, err)
			}
			if tc.failStage != "remove" && err == nil {
				t.Fatalf("expected materialization error when %s fails on %s", tc.failStage, tc.failName)
			}
			// Simulate restart: new instance MUST replay accounting-txn.json and yield consistent state & counters.
			ob.saveHookFn = nil
			re, err := NewAccountingOutbox(dir, 16)
			if err != nil {
				t.Fatalf("recovery NewAccountingOutbox failed: %v", err)
			}
			st := re.Status()
			if st.PendingCount != 3 || st.TotalEnqueued != 3 {
				t.Fatalf("expected consistent recovered counts (pending=3 total=3), got %+v", st)
			}
			// Txn journal should be cleaned up after successful replay.
			if _, statErr := os.Stat(filepath.Join(dir, outboxTxnFileName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s removed after replay, err=%v", outboxTxnFileName, statErr)
			}
			// Next sequence number for s1 MUST remain strictly monotonic (3 > 2).
			e4, err := re.Enqueue(AccountingEvent{ID: "e-4", SessionID: "s1", StatusType: "Stop", EventTime: 4})
			if err != nil {
				t.Fatal(err)
			}
			if e4.Seq != 3 {
				t.Fatalf("expected monotonic NextSeqBySess[s1]=3 after recovery, got %d", e4.Seq)
			}
		})
	}

	t.Run("restart_with_legacy_queue_ahead_of_state_reconciles_monotonic_seq", func(t *testing.T) {
		dir := t.TempDir()
		events := []AccountingEvent{
			{ID: "lg-1", SessionID: "s1", Seq: 5, StatusType: "Start", EventTime: 10},
			{ID: "lg-2", SessionID: "s1", Seq: 6, StatusType: "Interim-Update", EventTime: 11},
		}
		state := AccountingState{
			Version:       1,
			Generation:    1,
			TotalEnqueued: 1, // lagging behind len(events)+TotalAcked
			TotalAcked:    2,
			NextSeqBySess: map[string]uint64{"s1": 2}, // lagging behind ev.Seq=6
		}
		eb, _ := json.Marshal(events)
		sb, _ := json.Marshal(state)
		if err := os.WriteFile(filepath.Join(dir, outboxFileName), eb, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, outboxStateFileName), sb, 0600); err != nil {
			t.Fatal(err)
		}
		re, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		st := re.Status()
		if st.TotalEnqueued < st.TotalAcked+uint64(st.PendingCount) {
			t.Fatalf("TotalEnqueued invariant violated: %+v", st)
		}
		e3, err := re.Enqueue(AccountingEvent{ID: "lg-3", SessionID: "s1", StatusType: "Stop", EventTime: 12})
		if err != nil {
			t.Fatal(err)
		}
		if e3.Seq != 7 {
			t.Fatalf("expected reconciled monotonic seq=7, got %d", e3.Seq)
		}
	})
}

func TestOutboxTryProcessEventBoundedAndTargeted(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 64)
	if err != nil {
		t.Fatal(err)
	}
	// Enqueue 35 older NAS events ahead of target Accounting-Off.
	for i := 0; i < 35; i++ {
		if _, err := ob.Enqueue(AccountingEvent{
			ID:         "old-nas-" + string(rune('a'+(i%26))) + "-" + time.Now().Format("150405.000000000"),
			StatusType: "Accounting-On",
			EventTime:  int64(i + 1),
		}); err != nil {
			t.Fatal(err)
		}
	}
	offEv, err := ob.Enqueue(AccountingEvent{ID: "target-off-1", StatusType: "Accounting-Off", TermCause: 6, EventTime: 99})
	if err != nil {
		t.Fatal(err)
	}

	// Sender fails for old events but succeeds for target Accounting-Off.
	ob.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
		if ev.ID == offEv.ID {
			return nil
		}
		return errors.New("old event still failing")
	})
	acked, pending, err := ob.TryProcessEvent(ClientConfig{}, offEv.ID, time.Second)
	if err != nil || !acked || pending {
		t.Fatalf("expected target Accounting-Off acked despite 35 older failing NAS events, got acked=%v pending=%v err=%v", acked, pending, err)
	}
	if ob.ContainsEvent(offEv.ID) {
		t.Fatal("expected acked target Accounting-Off removed from outbox")
	}
	if ob.Status().PendingCount != 35 {
		t.Fatalf("expected 35 older events preserved untouched, got %d", ob.Status().PendingCount)
	}

	// Blocked procMu worker: TryProcessEvent must return (false, true, err) within timeout without hanging.
	ob.procMu.Lock()
	defer ob.procMu.Unlock()
	if _, err := ob.Enqueue(AccountingEvent{ID: "target-off-2", StatusType: "Accounting-Off", TermCause: 6, EventTime: 100}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	acked2, pending2, err2 := ob.TryProcessEvent(ClientConfig{}, "target-off-2", 60*time.Millisecond)
	if err2 == nil || acked2 || !pending2 {
		t.Fatalf("expected non-blocking pending result when procMu held, got acked=%v pending=%v err=%v", acked2, pending2, err2)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("TryProcessEvent blocked too long: %s", time.Since(start))
	}
}
