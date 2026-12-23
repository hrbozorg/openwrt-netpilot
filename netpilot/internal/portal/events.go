package portal

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxAuditEvents = 200

// AuditEvent captures operational events in an in-memory ring buffer (zero flash wear).
type AuditEvent struct {
	Time     string `json:"time"`
	Level    string `json:"level"`    // info, warn, error
	Category string `json:"category"` // auth, radius, coa, session, backup, system
	Message  string `json:"message"`
}

type eventLog struct {
	mu    sync.Mutex
	items []AuditEvent
	next  int
	full  bool
}

func (l *eventLog) add(level, category, msg string) {
	ev := AuditEvent{
		Time:     time.Now().UTC().Format(time.RFC3339),
		Level:    level,
		Category: category,
		Message:  msg,
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.items == nil {
		l.items = make([]AuditEvent, maxAuditEvents)
	}
	l.items[l.next] = ev
	l.next++
	if l.next >= maxAuditEvents {
		l.next = 0
		l.full = true
	}
}

func (l *eventLog) list(limit int, category string) []AuditEvent {
	if limit <= 0 {
		limit = 100
	} else if limit > maxAuditEvents {
		limit = maxAuditEvents
	}
	cat := strings.ToLower(strings.TrimSpace(category))
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.items) == 0 {
		return []AuditEvent{}
	}
	total := l.next
	if l.full {
		total = maxAuditEvents
	}
	out := make([]AuditEvent, 0, minInt(total, limit))
	for i := 0; i < total && len(out) < limit; i++ {
		idx := (l.next - 1 - i + maxAuditEvents) % maxAuditEvents
		ev := l.items[idx]
		if cat != "" && strings.ToLower(ev.Category) != cat {
			continue
		}
		out = append(out, ev)
	}
	return out
}

func (l *eventLog) clear() {
	l.mu.Lock()
	l.items = nil
	l.next = 0
	l.full = false
	l.mu.Unlock()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *Server) recordEvent(level, category, msg string) {
	s.events.add(level, category, msg)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		limit := 100
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				limit = n
			}
		}
		category := r.URL.Query().Get("category")
		writeJSON(w, http.StatusOK, map[string]any{
			"events": s.events.list(limit, category),
		})
	case http.MethodDelete:
		s.events.clear()
		writeJSON(w, http.StatusOK, map[string]any{"cleared": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}
