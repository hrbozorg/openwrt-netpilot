package portal

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"netpilot/internal/db"
)

func TestAuditEventLogRingBufferAndAPI(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "ev.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	srv := NewServer(store, []string{"br-lan"}, "sec", t.TempDir())
	srv.DisableAuth = true
	for i := 0; i < maxAuditEvents+15; i++ {
		cat := "radius"
		if i%2 == 0 {
			cat = "coa"
		}
		srv.recordEvent("info", cat, fmt.Sprintf("evt-%d", i))
	}
	h := srv.Routes()

	// All events capped at maxAuditEvents, newest first
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/events?limit=250", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/events: %d", rec.Code)
	}
	var all struct {
		Events []AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	if len(all.Events) != maxAuditEvents {
		t.Fatalf("expected %d events, got %d", maxAuditEvents, len(all.Events))
	}
	wantFirst := fmt.Sprintf("evt-%d", maxAuditEvents+14)
	if all.Events[0].Message != wantFirst {
		t.Fatalf("expected newest %s, got %s", wantFirst, all.Events[0].Message)
	}

	// Category filter
	fRec := httptest.NewRecorder()
	h.ServeHTTP(fRec, httptest.NewRequest(http.MethodGet, "/api/events?limit=10&category=coa", nil))
	var filt struct {
		Events []AuditEvent `json:"events"`
	}
	if err := json.Unmarshal(fRec.Body.Bytes(), &filt); err != nil || len(filt.Events) != 10 {
		t.Fatalf("filtered events unexpected: len=%d err=%v", len(filt.Events), err)
	}
	for _, ev := range filt.Events {
		if ev.Category != "coa" {
			t.Fatalf("non-coa event leaked into filter: %+v", ev)
		}
	}

	// Clear
	dRec := httptest.NewRecorder()
	h.ServeHTTP(dRec, httptest.NewRequest(http.MethodDelete, "/api/events", nil))
	if dRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/events: %d", dRec.Code)
	}
	eRec := httptest.NewRecorder()
	h.ServeHTTP(eRec, httptest.NewRequest(http.MethodGet, "/api/events", nil))
	var empty struct {
		Events []AuditEvent `json:"events"`
	}
	_ = json.Unmarshal(eRec.Body.Bytes(), &empty)
	if len(empty.Events) != 0 {
		t.Fatalf("expected 0 events after clear, got %d", len(empty.Events))
	}
}
