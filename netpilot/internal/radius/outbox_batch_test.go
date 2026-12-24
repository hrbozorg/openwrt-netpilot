package radius

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAccountingOutboxEnqueueBatchGuarantees(t *testing.T) {
	dir := t.TempDir()
	ob, err := NewAccountingOutbox(dir, 4)
	if err != nil {
		t.Fatal(err)
	}

	// Batch with idempotent duplicate, Interim-Update coalescing, and per-session ordering.
	batch := []AccountingEvent{
		{ID: "e1", SessionID: "s1", StatusType: "Start", EventTime: 1},
		{ID: "e1", SessionID: "s1", StatusType: "Start", EventTime: 1}, // duplicate ID
		{ID: "e2", SessionID: "s1", StatusType: "Interim-Update", BytesIn: 100, EventTime: 2},
		{ID: "e3", SessionID: "s1", StatusType: "Interim-Update", BytesIn: 250, EventTime: 3}, // coalesces e2
		{ID: "e4", SessionID: "s2", StatusType: "Start", EventTime: 4},
	}
	saved, err := ob.EnqueueBatch(batch)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	if len(saved) != 5 {
		t.Fatalf("expected 5 confirmed results (incl. idempotent dup), got %d", len(saved))
	}
	// Disk queue should hold exactly 3 entries: e1 (s1 Start), e3 (s1 Interim 250), e4 (s2 Start).
	ob2, err := NewAccountingOutbox(dir, 4)
	if err != nil {
		t.Fatal(err)
	}
	st := ob2.Status()
	if st.PendingCount != 3 {
		t.Fatalf("expected 3 unique/coalesced events persisted, got %d", st.PendingCount)
	}
	if ob2.events[0].ID != "e1" || ob2.events[1].ID != "e3" || ob2.events[1].BytesIn != 250 || ob2.events[2].ID != "e4" {
		t.Fatalf("unexpected persisted batch order/content: %+v", ob2.events)
	}
	if ob2.events[0].Seq != 1 || ob2.events[1].Seq != 2 || ob2.events[2].Seq != 1 {
		t.Fatalf("unexpected per-session seq numbers: %d, %d, %d", ob2.events[0].Seq, ob2.events[1].Seq, ob2.events[2].Seq)
	}

	// Capacity overflow mid-batch: accepted prefix MUST persist atomically, rejected tail reported.
	overflowBatch := []AccountingEvent{
		{ID: "e5", SessionID: "s3", StatusType: "Start", EventTime: 5},
		{ID: "e6", SessionID: "s4", StatusType: "Start", EventTime: 6}, // exceeds maxEvents=4
	}
	saved2, err2 := ob2.EnqueueBatch(overflowBatch)
	if err2 == nil {
		t.Fatal("expected overflow error on second event")
	}
	if len(saved2) != 1 || saved2[0].ID != "e5" {
		t.Fatalf("expected confirmed prefix [e5], got %+v", saved2)
	}
	if st2 := ob2.Status(); st2.PendingCount != 4 || st2.OverflowCount != 1 {
		t.Fatalf("expected PendingCount=4 OverflowCount=1, got %+v", st2)
	}

	// Persistence error: must return (nil, err) and NOT corrupt in-memory state.
	badDir := filepath.Join(t.TempDir(), "readonly-ob")
	obBad, err := NewAccountingOutbox(badDir, 8)
	if err != nil {
		t.Fatal(err)
	}
	// Replace accounting-outbox.json with a directory so saveJSONLocked fails on rename.
	if err := os.MkdirAll(filepath.Join(badDir, outboxFileName), 0700); err != nil {
		t.Fatal(err)
	}
	savedBad, errBad := obBad.EnqueueBatch([]AccountingEvent{
		{ID: "bad1", SessionID: "s1", StatusType: "Start", EventTime: 1},
	})
	if errBad == nil || len(savedBad) != 0 {
		t.Fatalf("expected (nil, err) on persistence failure, got saved=%+v err=%v", savedBad, errBad)
	}
	if len(obBad.events) != 0 {
		t.Fatalf("expected in-memory queue untouched on persistence failure, got %d", len(obBad.events))
	}
}
