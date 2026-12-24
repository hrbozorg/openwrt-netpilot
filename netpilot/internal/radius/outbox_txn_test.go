package radius

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"netpilot/internal/db"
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
		saved, committed, err := ob.EnqueueContext(context.Background(), AccountingEvent{ID: "fail-1", SessionID: "s2", StatusType: "Start", EventTime: 2})
		if err == nil || committed || saved.ID != "" {
			t.Fatalf("expected uncommitted error when txn write fails, got saved=%+v committed=%v err=%v", saved, committed, err)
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

	t.Run("txn_rename_fails_leaves_both_files_untouched", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.Enqueue(AccountingEvent{ID: "base-1", SessionID: "s1", StatusType: "Start", EventTime: 1}); err != nil {
			t.Fatal(err)
		}
		ob.saveHookFn = func(stage, name string) error {
			if stage == "rename" && name == outboxTxnFileName {
				return errors.New("injected txn rename error")
			}
			return nil
		}
		saved, committed, err := ob.EnqueueContext(context.Background(), AccountingEvent{ID: "fail-r", SessionID: "s2", StatusType: "Start", EventTime: 2})
		if err == nil || committed || saved.ID != "" {
			t.Fatalf("expected uncommitted error when txn rename fails, got saved=%+v committed=%v err=%v", saved, committed, err)
		}
		ob.saveHookFn = nil

		re, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if st := re.Status(); st.PendingCount != 1 || st.TotalEnqueued != 1 {
			t.Fatalf("expected base state unchanged after txn rename failure, got %+v", st)
		}
	})

	for _, tc := range []struct {
		name      string
		failStage string
		failName  string
		keepTxn   bool
	}{
		{"dirsync_fails_after_txn_rename", "dirsync", outboxTxnFileName, true},
		{"events_materialize_fails", "write", outboxFileName, true},
		{"events_rename_ok_state_temp_write_fails", "write", outboxStateFileName, true},
		{"events_rename_ok_state_rename_fails", "rename", outboxStateFileName, true},
		{"dirsync_fails_after_target_materialize", "dirsync", "targets", true},
		{"txn_remove_fails_after_materialize", "remove", outboxTxnFileName, true},
		{"dirsync_fails_after_txn_remove", "dirsync", outboxTxnFileName + ":remove", false},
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
			saved, committed, err := ob.enqueueBatchContext(context.Background(), []AccountingEvent{
				{ID: "e-2", SessionID: "s1", StatusType: "Interim-Update", BytesIn: 512, EventTime: 2},
				{ID: "e-3", SessionID: "s2", StatusType: "Start", EventTime: 3},
			})
			if !committed || len(saved) != 2 || err == nil {
				t.Fatalf("post-rename failure MUST report committed=true with confirmed events and err: saved=%d committed=%v err=%v", len(saved), committed, err)
			}
			// Preserve journal on any pre-remove failure.
			_, statErr := os.Stat(filepath.Join(dir, outboxTxnFileName))
			if tc.keepTxn && statErr != nil {
				t.Fatalf("expected %s preserved after %s failure: %v", outboxTxnFileName, tc.name, statErr)
			}

			// Simulate restart: new instance MUST recover authoritative generation 2 cleanly.
			ob.saveHookFn = nil
			re, err := NewAccountingOutbox(dir, 16)
			if err != nil {
				t.Fatalf("recovery NewAccountingOutbox failed: %v", err)
			}
			st := re.Status()
			if st.PendingCount != 3 || st.TotalEnqueued != 3 {
				t.Fatalf("expected authoritative gen=2 (pending=3 total=3), got %+v", st)
			}
			if re.state.Generation != 2 {
				t.Fatalf("expected recovered Generation=2, got %d", re.state.Generation)
			}
			if _, statErr := os.Stat(filepath.Join(dir, outboxTxnFileName)); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("expected %s removed after clean recovery, err=%v", outboxTxnFileName, statErr)
			}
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
			TotalEnqueued: 1,
			TotalAcked:    2,
			NextSeqBySess: map[string]uint64{"s1": 2},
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

func TestOutboxTxnJournalFailClosedOnCorruptOrUnsupported(t *testing.T) {
	seedLegacy := func(t *testing.T, dir string) string {
		t.Helper()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.Enqueue(AccountingEvent{ID: "old-1", SessionID: "s1", StatusType: "Start", EventTime: 1}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, outboxFileName))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	cases := []struct {
		name      string
		content   string
		keepTxn   bool
		checkBack bool
	}{
		{"empty_journal", "", true, false},
		{"whitespace_journal", "   \n\t", true, false},
		{"truncated_json", `{"version":1,"generation":2,"events":[{"id":"x"`, false, true},
		{"invalid_json", `NOT JSON AT ALL`, false, true},
		{"unsupported_version", `{"version":99,"generation":2,"events":[],"state":{"version":1,"generation":2,"total_enqueued":0,"total_acked":0}}`, true, false},
		{"missing_events_field", `{"version":1,"generation":2,"state":{"version":1,"generation":2,"total_enqueued":0,"total_acked":0}}`, true, false},
		{"zero_generation", `{"version":1,"generation":0,"events":[],"state":{"version":1,"generation":0,"total_enqueued":0,"total_acked":0}}`, true, false},
		{"generation_mismatch", `{"version":1,"generation":3,"events":[],"state":{"version":1,"generation":2,"total_enqueued":0,"total_acked":0}}`, true, false},
		{"inconsistent_state_counters", `{"version":1,"generation":2,"events":[{"id":"a","session_id":"s1","status_type":"Start","event_time":1}],"state":{"version":1,"generation":2,"total_enqueued":1,"total_acked":1}}`, true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			origEvents := seedLegacy(t, dir)
			txnPath := filepath.Join(dir, outboxTxnFileName)
			if err := os.WriteFile(txnPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewAccountingOutbox(dir, 16); err == nil {
				t.Fatalf("expected NewAccountingOutbox to FAIL CLOSED for %s", tc.name)
			}
			// Stale outbox file must NOT have been modified or replaced.
			afterEvents, err := os.ReadFile(filepath.Join(dir, outboxFileName))
			if err != nil || string(afterEvents) != origEvents {
				t.Fatalf("stale outbox file modified on fail-closed recovery: err=%v", err)
			}
			if tc.keepTxn {
				if _, err := os.Stat(txnPath); err != nil {
					t.Fatalf("journal %s must NOT be silently deleted on %s: %v", outboxTxnFileName, tc.name, err)
				}
			}
			if tc.checkBack {
				matches, _ := filepath.Glob(txnPath + ".corrupt.*")
				if len(matches) != 1 {
					t.Fatalf("expected corrupt journal preserved to .corrupt.* backup, got %v", matches)
				}
			}
		})
	}
}

func TestOutboxDeadlineAwareLockingAndSingleAttemptUDP(t *testing.T) {
	t.Run("in_process_dir_lock_held_respects_deadline", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		locked := make(chan struct{})
		release := make(chan struct{})
		defer close(release)
		go func() {
			_ = db.WithDirLock(dir, outboxLockFileName, func() error {
				close(locked)
				<-release
				return nil
			})
		}()
		<-locked

		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, committed, err := ob.EnqueueContext(ctx, AccountingEvent{ID: "dl-1", StatusType: "Accounting-Off", TermCause: 6, EventTime: 1})
		if err == nil || committed {
			t.Fatalf("expected uncommitted deadline error while dir lock held, got committed=%v err=%v", committed, err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("EnqueueContext did not respect deadline while dir lock held: %s", elapsed)
		}
	})

	t.Run("cross_process_flock_held_respects_deadline", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("cross-process flock is Unix-only; Windows uses intra-process dir lock")
		}
		if _, err := exec.LookPath("flock"); err != nil {
			t.Skip("flock CLI not available in container")
		}
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(dir, outboxLockFileName)
		ctxHold, cancelHold := context.WithCancel(context.Background())
		defer cancelHold()
		cmd := exec.CommandContext(ctxHold, "flock", "-x", lockPath, "sleep", "5")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancelHold(); _ = cmd.Wait() }()
		time.Sleep(80 * time.Millisecond)

		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, committed, err := ob.EnqueueContext(ctx, AccountingEvent{ID: "fl-1", StatusType: "Accounting-Off", TermCause: 6, EventTime: 1})
		if err == nil || committed {
			t.Fatalf("expected uncommitted deadline error while cross-process flock held, got committed=%v err=%v", committed, err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("EnqueueContext did not respect cross-process flock deadline: %s", elapsed)
		}
	})

	t.Run("unresponsive_udp_server_single_attempt_bounded", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		var packets atomic.Int64
		go func() {
			buf := make([]byte, 2048)
			for {
				_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				_, _, rErr := pc.ReadFrom(buf)
				if rErr == nil {
					packets.Add(1)
					continue
				}
				if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		cfg := ClientConfig{
			Server:   "127.0.0.1",
			AcctPort: pc.LocalAddr().(*net.UDPAddr).Port,
			Secret:   "single-attempt-secret-01",
			Timeout:  150 * time.Millisecond,
			Retries:  0, // previously rewritten to 2 by normalize()!
		}
		start := time.Now()
		err = SendAccountingEventContext(ctx, cfg, AccountingEvent{
			ID: "udp-1", StatusType: "Accounting-Off", TermCause: 6, EventTime: time.Now().Unix(),
		}, true)
		if err == nil {
			t.Fatal("expected timeout error from unresponsive UDP server")
		}
		if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
			t.Fatalf("single-attempt UDP send exceeded budget: %s", elapsed)
		}
		if got := packets.Load(); got != 1 {
			t.Fatalf("expected strictly 1 UDP packet sent (no hidden retry), got %d", got)
		}
	})
}

func TestOutboxStrictNASLifecycleOrdering(t *testing.T) {
	t.Run("older_pending_on_blocks_newer_off_until_on_succeeds", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 64)
		if err != nil {
			t.Fatal(err)
		}
		onEv, err := ob.Enqueue(AccountingEvent{ID: "nas-on-1", StatusType: "Accounting-On", EventTime: 1})
		if err != nil {
			t.Fatal(err)
		}
		offEv, err := ob.Enqueue(AccountingEvent{ID: "nas-off-1", StatusType: "Accounting-Off", TermCause: 6, EventTime: 2})
		if err != nil {
			t.Fatal(err)
		}

		var order []string
		var allowOn atomic.Bool
		ob.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
			order = append(order, ev.ID)
			if ev.ID == onEv.ID && !allowOn.Load() {
				return errors.New("server temporarily unreachable")
			}
			return nil
		})

		// While Accounting-On fails, Accounting-Off MUST NOT bypass it!
		res := ob.TryProcessEventContext(context.Background(), ClientConfig{}, offEv.ID)
		if res.Acked || !res.Pending || res.Err == nil || !strings.Contains(res.Err.Error(), "strict NAS FIFO order") {
			t.Fatalf("expected Accounting-Off blocked behind older Accounting-On, got %+v", res)
		}
		if len(order) != 1 || order[0] != onEv.ID {
			t.Fatalf("expected only older Accounting-On attempted, got %v", order)
		}

		// Simulate restart: ordering must persist cleanly.
		re, err := NewAccountingOutbox(dir, 64)
		if err != nil {
			t.Fatal(err)
		}
		onEv2, err := re.Enqueue(AccountingEvent{ID: "nas-on-2", StatusType: "Accounting-On", EventTime: 3})
		if err != nil {
			t.Fatal(err)
		}
		order = nil
		allowOn.Store(true)
		re.SetSendFunc(func(_ ClientConfig, ev AccountingEvent) error {
			order = append(order, ev.ID)
			return nil
		})

		// Requesting delivery of nas-on-2 must deliver nas-on-1 -> nas-off-1 -> nas-on-2 strictly in order!
		res2 := re.TryProcessEventContext(context.Background(), ClientConfig{}, onEv2.ID)
		if !res2.Acked || !res2.Committed || res2.Pending {
			t.Fatalf("expected clean ordered delivery, got %+v", res2)
		}
		if strings.Join(order, ",") != "nas-on-1,nas-off-1,nas-on-2" {
			t.Fatalf("NAS lifecycle events delivered out of order: got %v", order)
		}
	})

	t.Run("blocked_proc_mu_returns_pending_within_deadline", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.Enqueue(AccountingEvent{ID: "off-busy", StatusType: "Accounting-Off", TermCause: 6, EventTime: 1}); err != nil {
			t.Fatal(err)
		}
		ob.procMu.Lock()
		defer ob.procMu.Unlock()
		start := time.Now()
		acked, pending, err := ob.TryProcessEvent(ClientConfig{}, "off-busy", 60*time.Millisecond)
		if err == nil || acked || !pending {
			t.Fatalf("expected pending timeout when procMu held, got acked=%v pending=%v err=%v", acked, pending, err)
		}
		if time.Since(start) > time.Second {
			t.Fatalf("TryProcessEvent blocked too long: %s", time.Since(start))
		}
	})

	t.Run("ack_commit_materialize_failure_reports_acked_and_committed", func(t *testing.T) {
		dir := t.TempDir()
		ob, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := ob.Enqueue(AccountingEvent{ID: "off-ack-mat", StatusType: "Accounting-Off", TermCause: 6, EventTime: 1})
		if err != nil {
			t.Fatal(err)
		}
		ob.SetSendFunc(func(_ ClientConfig, _ AccountingEvent) error { return nil })
		ob.saveHookFn = func(stage, name string) error {
			if stage == "write" && name == outboxStateFileName {
				return errors.New("injected state materialize fail on ACK")
			}
			return nil
		}
		res := ob.TryProcessEventContext(context.Background(), ClientConfig{}, ev.ID)
		if !res.Acked || !res.Committed || res.Pending || res.MaterializeErr == nil {
			t.Fatalf("expected Acked=true Committed=true Pending=false MaterializeErr!=nil, got %+v", res)
		}
		ob.saveHookFn = nil
		re, err := NewAccountingOutbox(dir, 16)
		if err != nil {
			t.Fatalf("expected replay recovery after ACK materialize failure: %v", err)
		}
		if re.Status().PendingCount != 0 || re.Status().TotalAcked != 1 {
			t.Fatalf("expected ACK durably recovered (pending=0 acked=1), got %+v", re.Status())
		}
	})
}
