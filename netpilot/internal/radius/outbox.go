package radius

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"netpilot/internal/db"
)

const (
	outboxFileName         = "accounting-outbox.json"
	outboxStateFileName    = "accounting-state.json"
	outboxTxnFileName      = "accounting-txn.json"
	outboxLockFileName     = ".accounting-outbox.lock"
	DefaultOutboxMaxEvents = 512
	outboxBaseBackoff      = 2 * time.Second
	outboxMaxBackoff       = 5 * time.Minute
)

// outboxTxn is the single atomic write-ahead commit record written and fsynced BEFORE
// materializing accounting-outbox.json and accounting-state.json.
// Because accounting-txn.json is atomically renamed in one POSIX operation, a crash or
// write/rename failure while updating either target file cannot leave the outbox permanently
// inconsistent: the next loadLocked() replays the committed generation to repair both files.
type outboxTxn struct {
	Version    int               `json:"version"`
	Generation uint64            `json:"generation"`
	Events     []AccountingEvent `json:"events"`
	State      AccountingState   `json:"state"`
}

// AccountingEvent represents a single durable RFC 2866 Accounting-Request record.
type AccountingEvent struct {
	ID             string `json:"id"`
	SessionID      string `json:"session_id"`
	Seq            uint64 `json:"seq"`
	StatusType     string `json:"status_type"` // Start, Interim-Update, Stop, Accounting-On, Accounting-Off
	Username       string `json:"username,omitempty"`
	IP             string `json:"ip,omitempty"`
	MAC            string `json:"mac,omitempty"`
	NASID          string `json:"nas_id,omitempty"`
	NASIP          string `json:"nas_ip,omitempty"`
	BytesIn        int64  `json:"bytes_in,omitempty"`  // client download (NAS Acct-Output-Octets/Gigawords)
	BytesOut       int64  `json:"bytes_out,omitempty"` // client upload   (NAS Acct-Input-Octets/Gigawords)
	SessionTimeSec int    `json:"session_time_sec,omitempty"`
	TermCause      uint32 `json:"term_cause,omitempty"`
	EventTime      int64  `json:"event_time"`
	CreatedAt      string `json:"created_at"`
	Attempts       int    `json:"attempts"`
	NextRetryAt    string `json:"next_retry_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// AccountingState persists cumulative outbox diagnostics & per-session sequence counters.
type AccountingState struct {
	Version        int               `json:"version"`
	Generation     uint64            `json:"generation,omitempty"`
	LastSentAt     string            `json:"last_sent_at,omitempty"`
	LastAckAt      string            `json:"last_ack_at,omitempty"`
	LastOnAt       string            `json:"last_on_at,omitempty"`
	LastOffAt      string            `json:"last_off_at,omitempty"`
	LastError      string            `json:"last_error,omitempty"`
	TotalEnqueued  uint64            `json:"total_enqueued"`
	TotalAcked     uint64            `json:"total_acked"`
	TotalRetries   uint64            `json:"total_retries"`
	OverflowCount  uint64            `json:"overflow_count"`
	CorruptBackups uint64            `json:"corrupt_backups,omitempty"`
	NextSeqBySess  map[string]uint64 `json:"next_seq_by_session,omitempty"`
}

// OutboxStatus summarizes the live persistent Accounting Outbox for CLI and API diagnostics.
type OutboxStatus struct {
	Dir             string `json:"dir"`
	PendingCount    int    `json:"pending_count"`
	MaxEvents       int    `json:"max_events"`
	OldestCreatedAt string `json:"oldest_created_at,omitempty"`
	NextRetryAt     string `json:"next_retry_at,omitempty"`
	LastSentAt      string `json:"last_sent_at,omitempty"`
	LastAckAt       string `json:"last_ack_at,omitempty"`
	LastOnAt        string `json:"last_on_at,omitempty"`
	LastOffAt       string `json:"last_off_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	TotalEnqueued   uint64 `json:"total_enqueued"`
	TotalAcked      uint64 `json:"total_acked"`
	TotalRetries    uint64 `json:"total_retries"`
	OverflowCount   uint64 `json:"overflow_count"`
	CorruptBackups  uint64 `json:"corrupt_backups,omitempty"`
}

type deliveryOutcome struct {
	ev    AccountingEvent
	err   error
	now   time.Time
	retry bool
}

// AccountingOutbox is a lightweight, dependency-free, persistent at-least-once accounting queue.
//
// Concurrency model:
//   - mu protects only fast in-memory state and short disk critical sections; network I/O NEVER runs under mu.
//   - procMu serializes ProcessDue workers so only one worker delivers from an instance at a time.
//   - Every mutating disk operation runs under db.WithDirLock and reloads the latest on-disk snapshot first,
//     preventing separate processes (e.g. daemon and CLI) from clobbering each other's queued events.
type AccountingOutbox struct {
	mu         sync.Mutex
	procMu     sync.Mutex
	dir        string
	maxEvents  int
	sendFn     func(cfg ClientConfig, ev AccountingEvent) error
	events     []AccountingEvent
	state      AccountingState
	nowFn      func() time.Time
	saveHookFn func(stage, name string) error // test-only fault-injection hook
}

// NewAccountingOutbox opens (or recovers) the persistent Accounting Outbox inside dir.
func NewAccountingOutbox(dir string, maxEvents int) (*AccountingOutbox, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "/etc/netpilot/data"
	}
	if maxEvents <= 0 {
		maxEvents = DefaultOutboxMaxEvents
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create outbox dir %s: %w", dir, err)
	}
	ob := &AccountingOutbox{
		dir:       dir,
		maxEvents: maxEvents,
		sendFn:    SendAccountingEvent,
		nowFn:     func() time.Time { return time.Now().UTC() },
		state: AccountingState{
			Version:       1,
			NextSeqBySess: map[string]uint64{},
		},
	}
	if err := ob.load(); err != nil {
		return nil, err
	}
	return ob, nil
}

// SetSendFunc overrides the UDP sender (used by hermetic unit tests).
func (o *AccountingOutbox) SetSendFunc(fn func(cfg ClientConfig, ev AccountingEvent) error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if fn == nil {
		o.sendFn = SendAccountingEvent
	} else {
		o.sendFn = fn
	}
}

func (o *AccountingOutbox) now() time.Time {
	o.mu.Lock()
	fn := o.nowFn
	o.mu.Unlock()
	return fn()
}

func (o *AccountingOutbox) load() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return db.WithDirLock(o.dir, outboxLockFileName, func() error {
		return o.loadLocked()
	})
}

func reconcileStateFromEvents(state *AccountingState, events []AccountingEvent) {
	if state.NextSeqBySess == nil {
		state.NextSeqBySess = map[string]uint64{}
	}
	if state.Version == 0 {
		state.Version = 1
	}
	for _, ev := range events {
		key := ev.SessionID
		if key == "" {
			key = "_nas_"
		}
		if ev.Seq > state.NextSeqBySess[key] {
			state.NextSeqBySess[key] = ev.Seq
		}
	}
	// Preserve internal counter invariant if a legacy partial write left TotalEnqueued lagging.
	minEnqueued := state.TotalAcked + uint64(len(events))
	if state.TotalEnqueued < minEnqueued {
		state.TotalEnqueued = minEnqueued
	}
}

func (o *AccountingOutbox) loadLocked() error {
	// Phase 0: if a committed write-ahead transaction journal exists, replay it first so
	// accounting-outbox.json and accounting-state.json are restored to one consistent generation.
	txnPath := filepath.Join(o.dir, outboxTxnFileName)
	if tb, tErr := os.ReadFile(txnPath); tErr == nil {
		if len(strings.TrimSpace(string(tb))) > 0 {
			var txn outboxTxn
			if jErr := json.Unmarshal(tb, &txn); jErr != nil {
				if _, pErr := o.preserveCorruptLocked(txnPath, jErr); pErr != nil {
					return fmt.Errorf("preserve corrupt %s: %w (original: %v)", outboxTxnFileName, pErr, jErr)
				}
			} else {
				reconcileStateFromEvents(&txn.State, txn.Events)
				if txn.Generation > txn.State.Generation {
					txn.State.Generation = txn.Generation
				}
				if err := o.materializeLocked(txn.Events, txn.State); err != nil {
					return fmt.Errorf("replay %s (gen=%d): %w", outboxTxnFileName, txn.Generation, err)
				}
				if err := o.removeTxnLocked(); err != nil {
					log.Printf("netpilot radius outbox: warning removing replayed %s: %v", outboxTxnFileName, err)
				}
				o.events = txn.Events
				o.state = txn.State
				return nil
			}
		} else {
			_ = os.Remove(txnPath)
		}
	} else if !errors.Is(tErr, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", outboxTxnFileName, tErr)
	}

	var state AccountingState
	statePath := filepath.Join(o.dir, outboxStateFileName)
	sb, err := os.ReadFile(statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", outboxStateFileName, err)
		}
		state = AccountingState{Version: 1, NextSeqBySess: map[string]uint64{}}
	} else if len(strings.TrimSpace(string(sb))) > 0 {
		if jErr := json.Unmarshal(sb, &state); jErr != nil {
			backupPath, pErr := o.preserveCorruptLocked(statePath, jErr)
			if pErr != nil {
				return fmt.Errorf("preserve corrupt %s: %w (original: %v)", outboxStateFileName, pErr, jErr)
			}
			state = AccountingState{
				Version:        1,
				NextSeqBySess:  map[string]uint64{},
				CorruptBackups: 1,
				LastError:      fmt.Sprintf("corrupt %s preserved at %s: %v", outboxStateFileName, filepath.Base(backupPath), jErr),
			}
			if sErr := o.saveJSONLocked(outboxStateFileName, state, 0600); sErr != nil {
				return sErr
			}
		}
	}
	if state.NextSeqBySess == nil {
		state.NextSeqBySess = map[string]uint64{}
	}
	if state.Version == 0 {
		state.Version = 1
	}

	var events []AccountingEvent
	evPath := filepath.Join(o.dir, outboxFileName)
	eb, err := os.ReadFile(evPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", outboxFileName, err)
		}
		events = nil
	} else if len(strings.TrimSpace(string(eb))) > 0 {
		if jErr := json.Unmarshal(eb, &events); jErr != nil {
			backupPath, pErr := o.preserveCorruptLocked(evPath, jErr)
			if pErr != nil {
				return fmt.Errorf("preserve corrupt %s: %w (original: %v)", outboxFileName, pErr, jErr)
			}
			state.CorruptBackups++
			state.LastError = fmt.Sprintf("corrupt %s preserved at %s: %v", outboxFileName, filepath.Base(backupPath), jErr)
			if sErr := o.saveJSONLocked(outboxStateFileName, state, 0600); sErr != nil {
				return sErr
			}
			events = nil
		}
	}

	reconcileStateFromEvents(&state, events)
	o.state = state
	o.events = events
	return nil
}

func (o *AccountingOutbox) saveHook(stage, name string) error {
	if o.saveHookFn != nil {
		return o.saveHookFn(stage, name)
	}
	return nil
}

func (o *AccountingOutbox) materializeLocked(events []AccountingEvent, state AccountingState) error {
	if events == nil {
		events = []AccountingEvent{}
	}
	if err := o.saveJSONLocked(outboxFileName, events, 0600); err != nil {
		return err
	}
	if err := o.saveJSONLocked(outboxStateFileName, state, 0600); err != nil {
		return err
	}
	return nil
}

func (o *AccountingOutbox) removeTxnLocked() error {
	if err := o.saveHook("remove", outboxTxnFileName); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(o.dir, outboxTxnFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// commitLocked atomically commits (events, state) across both accounting-outbox.json and
// accounting-state.json using accounting-txn.json as the single POSIX commit point:
//   - If writing/renaming accounting-txn.json fails, committed==false and neither file changed.
//   - Once accounting-txn.json is atomically renamed, committed==true and the generation is
//     durable even if materializing either target file fails; the next loadLocked() replays it.
func (o *AccountingOutbox) commitLocked(nextEvents []AccountingEvent, nextState AccountingState) (committed bool, err error) {
	if nextEvents == nil {
		nextEvents = []AccountingEvent{}
	}
	reconcileStateFromEvents(&nextState, nextEvents)
	nextState.Generation = o.state.Generation + 1
	txn := outboxTxn{
		Version:    1,
		Generation: nextState.Generation,
		Events:     nextEvents,
		State:      nextState,
	}
	if wErr := o.saveJSONLocked(outboxTxnFileName, txn, 0600); wErr != nil {
		return false, wErr
	}
	// Commit point reached: generation is now durably recorded in accounting-txn.json.
	o.events = nextEvents
	o.state = nextState

	if mErr := o.materializeLocked(nextEvents, nextState); mErr != nil {
		// Retain accounting-txn.json so the next loadLocked() finishes materializing cleanly.
		return true, fmt.Errorf("transaction committed (gen=%d) in %s, but materializing outbox files failed: %w", nextState.Generation, outboxTxnFileName, mErr)
	}
	if rErr := o.removeTxnLocked(); rErr != nil {
		// Files are already materialized at nextState.Generation; replaying txn on next load is idempotent.
		log.Printf("netpilot radius outbox: warning removing committed %s (gen=%d): %v", outboxTxnFileName, nextState.Generation, rErr)
	}
	return true, nil
}

// preserveCorruptLocked moves path to a collision-free backup filename (<path>.corrupt.<unix>.<n>).
// Returns an error if no backup could be created so callers NEVER discard/overwrite corrupt data.
func (o *AccountingOutbox) preserveCorruptLocked(path string, cause error) (string, error) {
	ts := o.nowFn().Unix()
	for seq := 0; seq < 1000; seq++ {
		candidate := fmt.Sprintf("%s.corrupt.%d", path, ts)
		if seq > 0 {
			candidate = fmt.Sprintf("%s.corrupt.%d.%d", path, ts, seq)
		}
		if _, stErr := os.Stat(candidate); stErr == nil {
			continue
		} else if !errors.Is(stErr, os.ErrNotExist) {
			return "", stErr
		}
		if err := os.Rename(path, candidate); err != nil {
			log.Printf("netpilot radius outbox: corrupt file %s (%v); backup rename failed: %v", path, cause, err)
			return "", err
		}
		log.Printf("netpilot radius outbox: corrupt file %s (%v) preserved at %s", path, cause, candidate)
		return candidate, nil
	}
	return "", fmt.Errorf("could not allocate unique backup name for corrupt file %s", path)
}

func (o *AccountingOutbox) saveJSONLocked(name string, src any, perm os.FileMode) error {
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(o.dir, "."+name+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := o.saveHook("write", name); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := o.saveHook("rename", name); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(o.dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

func cloneState(src AccountingState) AccountingState {
	dst := src
	dst.NextSeqBySess = make(map[string]uint64, len(src.NextSeqBySess))
	for k, v := range src.NextSeqBySess {
		dst.NextSeqBySess[k] = v
	}
	return dst
}

func newEventID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func outboxBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return outboxBaseBackoff
	}
	d := outboxBaseBackoff
	for i := 1; i < attempts; i++ {
		d *= 2
		if d >= outboxMaxBackoff {
			return outboxMaxBackoff
		}
	}
	return d
}

func (o *AccountingOutbox) normalizeEvent(ev AccountingEvent, now time.Time) (AccountingEvent, error) {
	if ev.ID == "" {
		ev.ID = newEventID()
	}
	if ev.EventTime <= 0 {
		ev.EventTime = now.Unix()
	}
	if ev.CreatedAt == "" {
		ev.CreatedAt = now.Format(time.RFC3339)
	}
	if ev.StatusType != "Accounting-On" && ev.StatusType != "Accounting-Off" && strings.TrimSpace(ev.SessionID) == "" {
		return AccountingEvent{}, fmt.Errorf("missing Acct-Session-Id for %s event", ev.StatusType)
	}
	return ev, nil
}

// applyEventLocked applies one normalized event to working copies of events and state.
// It enforces exact-ID idempotency, per-session Interim-Update coalescing, capacity/overflow
// semantics, and monotonic per-session sequence numbering.
// Returns (savedEvent, changed, err). When err != nil and err is an overflow, state.OverflowCount
// and state.LastError are updated on state so callers can persist the diagnostic counter.
func (o *AccountingOutbox) applyEventLocked(nextEvents *[]AccountingEvent, nextState *AccountingState, ev AccountingEvent) (AccountingEvent, bool, error) {
	// Idempotency: if an event with the exact same stable ID is already queued, return it cleanly.
	for _, cur := range *nextEvents {
		if cur.ID == ev.ID {
			return cur, false, nil
		}
	}

	// Coalesce duplicate pending Interim-Update for the same session (keep latest counters).
	if ev.StatusType == "Interim-Update" {
		for i := len(*nextEvents) - 1; i >= 0; i-- {
			if (*nextEvents)[i].SessionID == ev.SessionID && (*nextEvents)[i].StatusType == "Interim-Update" {
				ev.Seq = (*nextEvents)[i].Seq
				ev.Attempts = 0
				ev.NextRetryAt = ""
				ev.LastError = ""
				(*nextEvents)[i] = ev
				nextState.TotalEnqueued++
				return ev, true, nil
			}
		}
	}

	if len(*nextEvents) >= o.maxEvents {
		// Last resort before rejecting: coalesce any other duplicate pending Interim-Update across sessions.
		coalesced := false
		seenInterim := map[string]int{}
		for i := 0; i < len(*nextEvents); i++ {
			if (*nextEvents)[i].StatusType != "Interim-Update" {
				continue
			}
			if prevIdx, ok := seenInterim[(*nextEvents)[i].SessionID]; ok {
				*nextEvents = append((*nextEvents)[:prevIdx], (*nextEvents)[prevIdx+1:]...)
				coalesced = true
				break
			}
			seenInterim[(*nextEvents)[i].SessionID] = i
		}
		if !coalesced {
			nextState.OverflowCount++
			msg := fmt.Sprintf("accounting outbox full (%d/%d); refusing to silently drop %s for session=%s",
				len(*nextEvents), o.maxEvents, ev.StatusType, ev.SessionID)
			nextState.LastError = msg
			log.Printf("netpilot radius outbox: ERROR %s", msg)
			return AccountingEvent{}, false, fmt.Errorf("%s", msg)
		}
	}

	seqKey := ev.SessionID
	if seqKey == "" {
		seqKey = "_nas_"
	}
	nextState.NextSeqBySess[seqKey]++
	ev.Seq = nextState.NextSeqBySess[seqKey]
	*nextEvents = append(*nextEvents, ev)
	nextState.TotalEnqueued++
	return ev, true, nil
}

// Enqueue atomically persists an accounting event BEFORE network transmission.
// It reloads disk state under the directory lock so multiple independent processes/instances
// sharing dir never lose each other's events. Duplicate event IDs are treated idempotently.
func (o *AccountingOutbox) Enqueue(ev AccountingEvent) (AccountingEvent, error) {
	saved, err := o.EnqueueBatch([]AccountingEvent{ev})
	if len(saved) == 1 {
		return saved[0], err
	}
	return AccountingEvent{}, err
}

// EnqueueBatch atomically persists a FIFO batch of accounting events using a single
// directory lock acquisition, load, JSON serialization, and fsync per file.
// It preserves exact-ID idempotency, per-session ordering, Interim-Update coalescing,
// capacity/overflow counters, and durability guarantees.
// If an event fails validation or hits capacity after earlier events in the batch were
// accepted, the accepted prefix is persisted atomically and returned alongside the error
// so callers know exactly which events are durably stored. On disk/persistence failure,
// (nil, err) is returned and in-memory state is not modified.
func (o *AccountingOutbox) EnqueueBatch(evs []AccountingEvent) ([]AccountingEvent, error) {
	if len(evs) == 0 {
		return nil, nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.nowFn()

	var confirmed []AccountingEvent
	var batchErr error
	err := db.WithDirLock(o.dir, outboxLockFileName, func() error {
		if err := o.loadLocked(); err != nil {
			return err
		}
		nextEvents := append([]AccountingEvent(nil), o.events...)
		nextState := cloneState(o.state)
		eventsChanged := false
		stateChanged := false
		localConfirmed := make([]AccountingEvent, 0, len(evs))

		for _, rawEv := range evs {
			ev, nErr := o.normalizeEvent(rawEv, now)
			if nErr != nil {
				batchErr = nErr
				break
			}
			saved, changed, aErr := o.applyEventLocked(&nextEvents, &nextState, ev)
			if aErr != nil {
				stateChanged = true // OverflowCount / LastError updated
				batchErr = aErr
				break
			}
			if changed {
				eventsChanged = true
				stateChanged = true
			}
			localConfirmed = append(localConfirmed, saved)
		}

		if eventsChanged || stateChanged {
			committed, cErr := o.commitLocked(nextEvents, nextState)
			if committed {
				confirmed = localConfirmed
			}
			if cErr != nil {
				return cErr
			}
		} else {
			confirmed = localConfirmed
		}
		return nil
	})
	if err != nil {
		if len(confirmed) > 0 {
			// Batch IS durably committed in accounting-txn.json; never report as fully uncommitted.
			return confirmed, err
		}
		return nil, err
	}
	return confirmed, batchErr
}

// ProcessDue attempts to deliver due events while enforcing strict per-session FIFO ordering.
// Network I/O executes WITHOUT holding o.mu or the directory lock, so Enqueue and Status remain
// responsive during timeouts. Results are reconciled against freshly reloaded disk state by exact event ID
// so concurrent Enqueue calls or newer Interim-Updates are never lost or clobbered.
func (o *AccountingOutbox) ProcessDue(cfg ClientConfig, maxBatch int) (delivered, failed int, err error) {
	o.procMu.Lock()
	defer o.procMu.Unlock()
	if maxBatch <= 0 {
		maxBatch = 32
	}

	failedSess := map[string]bool{}
	remaining := maxBatch
	for remaining > 0 {
		// Phase 1: snapshot due events under short mu + dir lock (FIFO: at most the oldest due event per session).
		var batch []AccountingEvent
		var sendFn func(ClientConfig, AccountingEvent) error
		now := o.now()

		o.mu.Lock()
		sendFn = o.sendFn
		loadErr := db.WithDirLock(o.dir, outboxLockFileName, func() error {
			if lErr := o.loadLocked(); lErr != nil {
				return lErr
			}
			seenSess := map[string]bool{}
			for _, ev := range o.events {
				if len(batch) >= remaining {
					break
				}
				key := ev.SessionID
				if key == "" {
					key = "_nas_"
				}
				if seenSess[key] || failedSess[key] {
					continue
				}
				// Head-of-line FIFO blocking per session.
				if ev.NextRetryAt != "" {
					if nr, pErr := time.Parse(time.RFC3339, ev.NextRetryAt); pErr == nil && now.Before(nr) {
						seenSess[key] = true
						continue
					}
				}
				seenSess[key] = true
				batch = append(batch, ev)
			}
			return nil
		})
		o.mu.Unlock()

		if loadErr != nil {
			return delivered, failed, loadErr
		}
		if len(batch) == 0 {
			return delivered, failed, nil
		}

		// Phase 2: perform network I/O WITHOUT holding mu or the filesystem lock.
		outcomes := make([]deliveryOutcome, 0, len(batch))
		for _, ev := range batch {
			sendTime := o.now()
			sendErr := sendFn(cfg, ev)
			outcomes = append(outcomes, deliveryOutcome{
				ev:    ev,
				err:   sendErr,
				now:   sendTime,
				retry: ev.Attempts >= 1,
			})
		}

		// Phase 3: reload latest disk state and reconcile ONLY the exact acknowledged/failed event IDs.
		passDelivered := 0
		o.mu.Lock()
		persistErr := db.WithDirLock(o.dir, outboxLockFileName, func() error {
			if lErr := o.loadLocked(); lErr != nil {
				return lErr
			}
			nextEvents := append([]AccountingEvent(nil), o.events...)
			nextState := cloneState(o.state)
			changed := false

			for _, oc := range outcomes {
				idx := -1
				for i := range nextEvents {
					if nextEvents[i].ID == oc.ev.ID {
						idx = i
						break
					}
				}
				if oc.retry {
					nextState.TotalRetries++
				}
				nextState.LastSentAt = oc.now.Format(time.RFC3339)

				if oc.err == nil {
					delivered++
					passDelivered++
					nextState.TotalAcked++
					nextState.LastAckAt = oc.now.Format(time.RFC3339)
					nextState.LastError = ""
					changed = true
					switch oc.ev.StatusType {
					case "Accounting-On":
						nextState.LastOnAt = oc.now.Format(time.RFC3339)
					case "Accounting-Off":
						nextState.LastOffAt = oc.now.Format(time.RFC3339)
					}
					// Remove ONLY if the exact event ID is still present (never delete a newer coalesced Interim-Update!).
					if idx >= 0 {
						nextEvents = append(nextEvents[:idx], nextEvents[idx+1:]...)
						if oc.ev.StatusType == "Stop" {
							key := oc.ev.SessionID
							if key == "" {
								key = "_nas_"
							}
							hasMore := false
							for _, rem := range nextEvents {
								rk := rem.SessionID
								if rk == "" {
									rk = "_nas_"
								}
								if rk == key {
									hasMore = true
									break
								}
							}
							if !hasMore {
								delete(nextState.NextSeqBySess, key)
							}
						}
					}
					continue
				}

				failed++
				key := oc.ev.SessionID
				if key == "" {
					key = "_nas_"
				}
				failedSess[key] = true
				changed = true
				backoff := outboxBackoff(oc.ev.Attempts + 1)
				nextState.LastError = fmt.Sprintf("%s (%s): %v", oc.ev.StatusType, oc.ev.SessionID, oc.err)
				if idx >= 0 {
					nextEvents[idx].Attempts++
					nextEvents[idx].LastError = oc.err.Error()
					nextEvents[idx].NextRetryAt = oc.now.Add(backoff).Format(time.RFC3339)
					log.Printf("netpilot radius outbox: retry scheduled in %s for %s session=%s (attempt=%d): %v",
						backoff, oc.ev.StatusType, oc.ev.SessionID, nextEvents[idx].Attempts, oc.err)
				}
			}

			if !changed {
				return nil
			}
			_, cErr := o.commitLocked(nextEvents, nextState)
			return cErr
		})
		o.mu.Unlock()

		if persistErr != nil {
			return delivered, failed, persistErr
		}
		remaining -= len(batch)
		if passDelivered == 0 {
			break
		}
	}
	return delivered, failed, nil
}

// ContainsEvent reports whether an event with the given ID is currently pending in the outbox.
func (o *AccountingOutbox) ContainsEvent(id string) bool {
	if id == "" {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	found := false
	_ = db.WithDirLock(o.dir, outboxLockFileName, func() error {
		if lErr := o.loadLocked(); lErr != nil {
			return lErr
		}
		for _, ev := range o.events {
			if ev.ID == id {
				found = true
				break
			}
		}
		return nil
	})
	return found
}

// TryProcessEvent attempts to deliver ONE specific persisted event (by exact ID) within a
// bounded timeout without blocking indefinitely behind another ProcessDue worker holding procMu.
// Returns (acked, stillPending, err). When procMu cannot be acquired within timeout, returns
// (false, true, err) so shutdown callers never hang indefinitely or falsely claim delivery.
func (o *AccountingOutbox) TryProcessEvent(cfg ClientConfig, targetID string, timeout time.Duration) (acked bool, pending bool, err error) {
	if targetID == "" {
		return false, false, fmt.Errorf("missing target event ID")
	}
	deadline := time.Now().Add(timeout)
	acquired := false
	if timeout <= 0 {
		acquired = o.procMu.TryLock()
	} else {
		for {
			if o.procMu.TryLock() {
				acquired = true
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !acquired {
		return false, true, fmt.Errorf("outbox delivery worker busy; event %s remains persisted pending delivery", targetID)
	}
	defer o.procMu.Unlock()

	var target AccountingEvent
	var found bool
	var sendFn func(ClientConfig, AccountingEvent) error
	o.mu.Lock()
	sendFn = o.sendFn
	loadErr := db.WithDirLock(o.dir, outboxLockFileName, func() error {
		if lErr := o.loadLocked(); lErr != nil {
			return lErr
		}
		for _, ev := range o.events {
			if ev.ID == targetID {
				target = ev
				found = true
				break
			}
		}
		return nil
	})
	o.mu.Unlock()
	if loadErr != nil {
		return false, true, loadErr
	}
	if !found {
		return false, false, nil
	}

	// Cap per-attempt timeout to remaining shutdown budget when timeout > 0.
	sendCfg := cfg
	if timeout > 0 {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false, true, fmt.Errorf("delivery deadline expired before sending event %s", targetID)
		}
		if sendCfg.Timeout <= 0 || sendCfg.Timeout > rem {
			sendCfg.Timeout = rem
		}
		sendCfg.Retries = 0
	}

	sendTime := o.now()
	sendErr := sendFn(sendCfg, target)

	o.mu.Lock()
	persistErr := db.WithDirLock(o.dir, outboxLockFileName, func() error {
		if lErr := o.loadLocked(); lErr != nil {
			return lErr
		}
		nextEvents := append([]AccountingEvent(nil), o.events...)
		nextState := cloneState(o.state)
		idx := -1
		for i := range nextEvents {
			if nextEvents[i].ID == targetID {
				idx = i
				break
			}
		}
		if target.Attempts >= 1 {
			nextState.TotalRetries++
		}
		nextState.LastSentAt = sendTime.Format(time.RFC3339)
		if sendErr == nil {
			nextState.TotalAcked++
			nextState.LastAckAt = sendTime.Format(time.RFC3339)
			nextState.LastError = ""
			switch target.StatusType {
			case "Accounting-On":
				nextState.LastOnAt = sendTime.Format(time.RFC3339)
			case "Accounting-Off":
				nextState.LastOffAt = sendTime.Format(time.RFC3339)
			}
			if idx >= 0 {
				nextEvents = append(nextEvents[:idx], nextEvents[idx+1:]...)
			}
		} else {
			backoff := outboxBackoff(target.Attempts + 1)
			nextState.LastError = fmt.Sprintf("%s (%s): %v", target.StatusType, target.SessionID, sendErr)
			if idx >= 0 {
				nextEvents[idx].Attempts++
				nextEvents[idx].LastError = sendErr.Error()
				nextEvents[idx].NextRetryAt = sendTime.Add(backoff).Format(time.RFC3339)
			}
		}
		_, cErr := o.commitLocked(nextEvents, nextState)
		return cErr
	})
	o.mu.Unlock()

	if sendErr != nil {
		if persistErr != nil {
			return false, true, fmt.Errorf("%v (also failed persisting retry state: %v)", sendErr, persistErr)
		}
		return false, true, sendErr
	}
	if persistErr != nil {
		return false, true, fmt.Errorf("event %s delivered but failed persisting ack state: %w", targetID, persistErr)
	}
	return true, false, nil
}

// EnqueueAndSend durably enqueues ev first, then immediately tries to deliver due events.
// If UDP delivery fails, the event stays persisted in the outbox for retry.
func (o *AccountingOutbox) EnqueueAndSend(cfg ClientConfig, ev AccountingEvent) error {
	if _, err := o.Enqueue(ev); err != nil {
		return err
	}
	_, _, err := o.ProcessDue(cfg, 32)
	return err
}

// Status returns a snapshot of outbox health for API and CLI diagnostics.
// Never blocks on network I/O.
func (o *AccountingOutbox) Status() OutboxStatus {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := OutboxStatus{
		Dir:            o.dir,
		PendingCount:   len(o.events),
		MaxEvents:      o.maxEvents,
		LastSentAt:     o.state.LastSentAt,
		LastAckAt:      o.state.LastAckAt,
		LastOnAt:       o.state.LastOnAt,
		LastOffAt:      o.state.LastOffAt,
		LastError:      o.state.LastError,
		TotalEnqueued:  o.state.TotalEnqueued,
		TotalAcked:     o.state.TotalAcked,
		TotalRetries:   o.state.TotalRetries,
		OverflowCount:  o.state.OverflowCount,
		CorruptBackups: o.state.CorruptBackups,
	}
	if len(o.events) > 0 {
		st.OldestCreatedAt = o.events[0].CreatedAt
		var earliest time.Time
		for _, ev := range o.events {
			if ev.NextRetryAt == "" {
				st.NextRetryAt = "immediate"
				break
			}
			if t, err := time.Parse(time.RFC3339, ev.NextRetryAt); err == nil {
				if earliest.IsZero() || t.Before(earliest) {
					earliest = t
				}
			}
		}
		if st.NextRetryAt == "" && !earliest.IsZero() {
			st.NextRetryAt = earliest.Format(time.RFC3339)
		}
	}
	return st
}
