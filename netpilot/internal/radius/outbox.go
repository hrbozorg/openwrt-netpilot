package radius

import (
	"context"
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
	outboxFileName           = "accounting-outbox.json"
	outboxStateFileName      = "accounting-state.json"
	outboxTxnFileName        = "accounting-txn.json"
	outboxQuarantineFileName = "accounting-txn.quarantine.json"
	outboxLockFileName       = ".accounting-outbox.lock"
	DefaultOutboxMaxEvents   = 512
	outboxBaseBackoff        = 2 * time.Second
	outboxMaxBackoff         = 5 * time.Minute
)

// CommitStage precisely distinguishes transaction durability and finalization states.
type CommitStage string

const (
	CommitStageNone                CommitStage = "not_committed"
	CommitStageTxnRenamedUncertain CommitStage = "txn_renamed_dirsync_uncertain"
	CommitStageTxnDurable          CommitStage = "txn_durable_targets_incomplete"
	CommitStageTargetsDurable      CommitStage = "targets_durable_cleanup_incomplete"
	CommitStageFinalized           CommitStage = "finalized"
)

// IsDurable reports whether the transaction journal and its parent directory entry are confirmed durable.
func (s CommitStage) IsDurable() bool {
	return s == CommitStageTxnDurable || s == CommitStageTargetsDurable || s == CommitStageFinalized
}

// WasRenamed reports whether accounting-txn.json was renamed into place (commit may be durable or uncertain).
func (s CommitStage) WasRenamed() bool {
	return s != "" && s != CommitStageNone
}

type outboxQuarantine struct {
	Version    int    `json:"version"`
	Reason     string `json:"reason"`
	BackupFile string `json:"backup_file,omitempty"`
	DetectedAt string `json:"detected_at"`
}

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
	Dir              string `json:"dir"`
	PendingCount     int    `json:"pending_count"`
	MaxEvents        int    `json:"max_events"`
	OldestCreatedAt  string `json:"oldest_created_at,omitempty"`
	NextRetryAt      string `json:"next_retry_at,omitempty"`
	LastSentAt       string `json:"last_sent_at,omitempty"`
	LastAckAt        string `json:"last_ack_at,omitempty"`
	LastOnAt         string `json:"last_on_at,omitempty"`
	LastOffAt        string `json:"last_off_at,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	TotalEnqueued    uint64 `json:"total_enqueued"`
	TotalAcked       uint64 `json:"total_acked"`
	TotalRetries     uint64 `json:"total_retries"`
	OverflowCount    uint64 `json:"overflow_count"`
	CorruptBackups   uint64 `json:"corrupt_backups,omitempty"`
	Quarantined      bool   `json:"quarantined,omitempty"`
	QuarantineReason string `json:"quarantine_reason,omitempty"`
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
	mu           sync.Mutex
	procMu       sync.Mutex
	dir          string
	maxEvents    int
	sendFn       func(cfg ClientConfig, ev AccountingEvent) error
	customSendFn bool
	sendCtxFn    func(ctx context.Context, cfg ClientConfig, ev AccountingEvent) error
	events       []AccountingEvent
	state        AccountingState
	nowFn        func() time.Time
	saveHookFn   func(stage, name string) error // test-only fault-injection hook
}

// EventDeliveryResult reports the exact persistence, commit-stage, and acknowledgment state of a targeted delivery.
type EventDeliveryResult struct {
	Acked         bool        // true when the RADIUS server acknowledged the exact target event
	Stage         CommitStage // exact commit stage of the ACK/retry journal transition
	Committed     bool        // true when stage.WasRenamed() (journal renamed; see Stage for certainty)
	Pending       bool        // true when the event remains pending delivery in the Outbox
	AlreadyAbsent bool        // true when the event was not found in the Outbox
	CommitErr     error       // non-nil when ACK/retry commit was uncertain or incomplete after rename
	Err           error
}

// NewAccountingOutbox opens (or recovers) the persistent Accounting Outbox inside dir.
func NewAccountingOutbox(dir string, maxEvents int) (*AccountingOutbox, error) {
	return NewAccountingOutboxContext(context.Background(), dir, maxEvents)
}

// NewAccountingOutboxContext opens (or recovers) the persistent Accounting Outbox inside dir.
//
// Deadline semantics:
//   - Cancellable: in-process mutex waits (o.mu), directory lock acquisition, and cross-process
//     Unix flock polling honor ctx, with ctx.Err() checked between recoverable stages.
//   - Non-cancellable: synchronous filesystem syscalls (MkdirAll, ReadFile, Write, Rename, fsync,
//     and directory fsync) cannot be forcibly interrupted by Go context cancellation once entered
//     and may exceed the nominal deadline on slow or stalled storage.
func NewAccountingOutboxContext(ctx context.Context, dir string, maxEvents int) (*AccountingOutbox, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("outbox init canceled before start: %w", err)
	}
	if strings.TrimSpace(dir) == "" {
		dir = "/etc/netpilot/data"
	}
	if maxEvents <= 0 {
		maxEvents = DefaultOutboxMaxEvents
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create outbox dir %s: %w", dir, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("outbox init canceled after directory check: %w", err)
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
	if err := ob.loadContext(ctx); err != nil {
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
		o.customSendFn = false
	} else {
		o.sendFn = fn
		o.customSendFn = true
	}
}

func (o *AccountingOutbox) now() time.Time {
	o.mu.Lock()
	fn := o.nowFn
	o.mu.Unlock()
	return fn()
}

func (o *AccountingOutbox) load() error {
	return o.loadContext(context.Background())
}

func (o *AccountingOutbox) loadContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := lockMutexContext(ctx, &o.mu); err != nil {
		return err
	}
	defer o.mu.Unlock()
	return db.WithDirLockContext(ctx, o.dir, outboxLockFileName, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return o.loadLockedContext(ctx)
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

func validateOutboxTxn(txn outboxTxn) error {
	if txn.Version != 1 {
		return fmt.Errorf("unsupported %s version %d", outboxTxnFileName, txn.Version)
	}
	if txn.Generation == 0 {
		return fmt.Errorf("invalid %s generation 0", outboxTxnFileName)
	}
	if txn.Events == nil {
		return fmt.Errorf("missing required events field in %s (gen=%d)", outboxTxnFileName, txn.Generation)
	}
	if txn.State.Version != 1 {
		return fmt.Errorf("unsupported state version %d in %s (gen=%d)", txn.State.Version, outboxTxnFileName, txn.Generation)
	}
	if txn.State.Generation != txn.Generation {
		return fmt.Errorf("generation mismatch in %s: txn=%d state=%d", outboxTxnFileName, txn.Generation, txn.State.Generation)
	}
	minEnqueued := txn.State.TotalAcked + uint64(len(txn.Events))
	if txn.State.TotalEnqueued < minEnqueued {
		return fmt.Errorf("inconsistent state counters in %s (gen=%d): total_enqueued=%d < total_acked=%d + pending=%d",
			outboxTxnFileName, txn.Generation, txn.State.TotalEnqueued, txn.State.TotalAcked, len(txn.Events))
	}
	return nil
}

func (o *AccountingOutbox) writeQuarantineLocked(reason, backupFile string) error {
	q := outboxQuarantine{
		Version:    1,
		Reason:     reason,
		BackupFile: backupFile,
		DetectedAt: o.nowFn().Format(time.RFC3339),
	}
	if err := o.saveJSONLocked(outboxQuarantineFileName, q, 0600); err != nil {
		return err
	}
	if dErr := o.syncDirLocked("quarantine"); dErr != nil {
		return fmt.Errorf("fsync outbox directory after quarantine marker: %w", dErr)
	}
	return nil
}

// CheckQuarantine inspects dir for a persistent accounting-txn.quarantine.json marker
// independently of whether an AccountingOutbox instance can be initialized.
// Returns (true, reason) whenever the marker exists or is unreadable.
func CheckQuarantine(dir string) (bool, string) {
	if strings.TrimSpace(dir) == "" {
		dir = "/etc/netpilot/data"
	}
	qPath := filepath.Join(dir, outboxQuarantineFileName)
	b, err := os.ReadFile(qPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, ""
		}
		return true, fmt.Sprintf("unreadable quarantine marker %s: %v", outboxQuarantineFileName, err)
	}
	var q outboxQuarantine
	if jErr := json.Unmarshal(b, &q); jErr != nil || strings.TrimSpace(q.Reason) == "" {
		return true, fmt.Sprintf("quarantine marker %s present (unparsed)", outboxQuarantineFileName)
	}
	if q.BackupFile != "" {
		return true, fmt.Sprintf("%s (backup=%s)", q.Reason, q.BackupFile)
	}
	return true, q.Reason
}

func (o *AccountingOutbox) readQuarantineStatus() (bool, string) {
	return CheckQuarantine(o.dir)
}

func (o *AccountingOutbox) loadLocked() error {
	return o.loadLockedContext(context.Background())
}

func (o *AccountingOutbox) loadLockedContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Phase -1: persistent quarantine check. Once a corrupt/invalid transaction journal is
	// quarantined, ALL subsequent operations fail closed until explicit operator recovery.
	if qActive, qReason := o.readQuarantineStatus(); qActive {
		return fmt.Errorf("accounting outbox QUARANTINED (%s); refusing to load stale outbox/state files", qReason)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// Phase 0: if a write-ahead transaction journal exists, replay it ONLY if fully valid.
	// Any empty, corrupt, truncated, unsupported, or inconsistent journal writes a durable
	// quarantine marker and FAILS CLOSED so recovery never silently falls back to stale files.
	txnPath := filepath.Join(o.dir, outboxTxnFileName)
	if tb, tErr := os.ReadFile(txnPath); tErr == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(strings.TrimSpace(string(tb))) == 0 {
			reason := fmt.Sprintf("empty %s detected", outboxTxnFileName)
			if qErr := o.writeQuarantineLocked(reason, outboxTxnFileName); qErr != nil {
				return fmt.Errorf("%s and failed to write quarantine marker: %w", reason, qErr)
			}
			return fmt.Errorf("%s; quarantined and refusing to delete journal or fall back to stale outbox files", reason)
		}
		var txn outboxTxn
		if jErr := json.Unmarshal(tb, &txn); jErr != nil {
			// Invariant: NEVER rename or remove the canonical invalid journal before a durable
			// quarantine marker has been written, file-fsynced, renamed, and directory-fsynced.
			reason := fmt.Sprintf("corrupt %s: %v", outboxTxnFileName, jErr)
			if qErr := o.writeQuarantineLocked(reason, outboxTxnFileName); qErr != nil {
				return fmt.Errorf("%s and failed to durably commit quarantine marker (canonical %s kept in place): %w", reason, outboxTxnFileName, qErr)
			}
			backupPath, pErr := o.preserveCorruptLocked(txnPath, jErr)
			if pErr != nil {
				return fmt.Errorf("%s quarantined (marker durable), but failed to preserve evidence copy from %s: %w", reason, outboxTxnFileName, pErr)
			}
			if dErr := o.syncDirLocked("preserve_corrupt"); dErr != nil {
				return fmt.Errorf("%s quarantined (marker durable) and moved to %s, but directory fsync failed: %w", reason, filepath.Base(backupPath), dErr)
			}
			// Best-effort atomic update of BackupFile to reference the preserved .corrupt.* evidence.
			// The quarantine marker is already durable, so an update failure never weakens fail-closed state.
			_ = o.writeQuarantineLocked(reason, filepath.Base(backupPath))
			return fmt.Errorf("corrupt %s quarantined and preserved at %s; refusing to fall back to stale outbox files: %v",
				outboxTxnFileName, filepath.Base(backupPath), jErr)
		}
		if vErr := validateOutboxTxn(txn); vErr != nil {
			reason := fmt.Sprintf("invalid %s: %v", outboxTxnFileName, vErr)
			if qErr := o.writeQuarantineLocked(reason, outboxTxnFileName); qErr != nil {
				return fmt.Errorf("%s and failed to write quarantine marker: %w", reason, qErr)
			}
			return fmt.Errorf("%s; quarantined and refusing to fall back to stale outbox files", reason)
		}
		if txn.State.NextSeqBySess == nil {
			txn.State.NextSeqBySess = map[string]uint64{}
		}
		reconcileStateFromEvents(&txn.State, txn.Events)
		if err := o.materializeLocked(txn.Events, txn.State); err != nil {
			return fmt.Errorf("replay %s (gen=%d): %w", outboxTxnFileName, txn.Generation, err)
		}
		if err := o.removeTxnLocked(); err != nil {
			return fmt.Errorf("finalize replayed %s (gen=%d): %w", outboxTxnFileName, txn.Generation, err)
		}
		o.events = txn.Events
		o.state = txn.State
		return nil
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

func (o *AccountingOutbox) syncDirLocked(label string) error {
	if err := o.saveHook("dirsync", label); err != nil {
		return err
	}
	return syncDir(o.dir)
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
	if err := o.syncDirLocked("targets"); err != nil {
		return fmt.Errorf("fsync outbox directory after target materialization: %w", err)
	}
	return nil
}

func (o *AccountingOutbox) removeTxnLocked() error {
	if err := o.saveHook("remove", outboxTxnFileName); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(o.dir, outboxTxnFileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if dErr := o.syncDirLocked(outboxTxnFileName + ":remove"); dErr != nil {
		return fmt.Errorf("fsync outbox directory after removing %s: %w", outboxTxnFileName, dErr)
	}
	return nil
}

// commitLocked atomically commits (events, state) across both accounting-outbox.json and
// accounting-state.json using accounting-txn.json + POSIX parent directory fsync.
// NOTE: Synchronous POSIX fsync() and directory fsync() calls cannot be forcibly interrupted
// by Go context cancellation; callers check ctx.Err() before starting commitLocked.
// Returned CommitStage distinguishes:
//   - CommitStageNone: journal rename did not occur; target files untouched.
//   - CommitStageTxnRenamedUncertain: journal renamed, but parent dir fsync failed (durability uncertain).
//   - CommitStageTxnDurable: journal + dir entry durable, but target materialization/dir fsync failed.
//   - CommitStageTargetsDurable: targets + dir entries durable, but journal removal/dir fsync failed.
//   - CommitStageFinalized: targets durable, journal removed and parent dir fsynced.
func (o *AccountingOutbox) commitLocked(nextEvents []AccountingEvent, nextState AccountingState) (stage CommitStage, err error) {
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
		return CommitStageNone, wErr
	}
	// From this point onward, accounting-txn.json has been renamed into place.
	// Preserve the journal on any subsequent error and never report definitely uncommitted.
	o.events = nextEvents
	o.state = nextState

	if dErr := o.syncDirLocked(outboxTxnFileName); dErr != nil {
		return CommitStageTxnRenamedUncertain, fmt.Errorf("journal %s renamed (gen=%d) but parent dir fsync failed (durability uncertain; journal preserved): %w", outboxTxnFileName, nextState.Generation, dErr)
	}

	if mErr := o.materializeLocked(nextEvents, nextState); mErr != nil {
		return CommitStageTxnDurable, fmt.Errorf("transaction durable in %s (gen=%d), but materializing outbox files failed: %w", outboxTxnFileName, nextState.Generation, mErr)
	}
	if rErr := o.removeTxnLocked(); rErr != nil {
		return CommitStageTargetsDurable, fmt.Errorf("targets materialized & durable (gen=%d), but journal cleanup failed: %w", nextState.Generation, rErr)
	}
	return CommitStageFinalized, nil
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
func lockMutexContext(ctx context.Context, mu *sync.Mutex) error {
	if ctx == nil {
		mu.Lock()
		return nil
	}
	for {
		if mu.TryLock() {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		t := time.NewTimer(5 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

// EnqueueContext durably persists one event bounded by ctx across cancellable lock acquisition,
// reload, and journal commit (note: synchronous POSIX fsync syscalls inside commitLocked cannot
// be forcibly interrupted once started).
// Returns (savedEvent, stage, err). If only OverflowCount was persisted because the queue was
// full, stage is CommitStageNone for this event.
func (o *AccountingOutbox) EnqueueContext(ctx context.Context, ev AccountingEvent) (AccountingEvent, CommitStage, error) {
	saved, stage, err := o.enqueueBatchContext(ctx, []AccountingEvent{ev})
	if len(saved) == 1 {
		return saved[0], stage, err
	}
	return AccountingEvent{}, CommitStageNone, err
}

func (o *AccountingOutbox) enqueueBatchContext(ctx context.Context, evs []AccountingEvent) ([]AccountingEvent, CommitStage, error) {
	if len(evs) == 0 {
		return nil, CommitStageNone, nil
	}
	if err := lockMutexContext(ctx, &o.mu); err != nil {
		return nil, CommitStageNone, err
	}
	defer o.mu.Unlock()
	now := o.nowFn()

	var confirmed []AccountingEvent
	stage := CommitStageNone
	var batchErr error
	err := db.WithDirLockContext(ctx, o.dir, outboxLockFileName, func() error {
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
			// Do not begin a synchronous commit after the deadline has already expired.
			if cErr := ctx.Err(); cErr != nil {
				return cErr
			}
			var cErr error
			stage, cErr = o.commitLocked(nextEvents, nextState)
			if stage.WasRenamed() {
				confirmed = localConfirmed
			}
			if cErr != nil {
				return cErr
			}
		} else {
			stage = CommitStageFinalized
			confirmed = localConfirmed
		}
		return nil
	})
	if err != nil {
		if len(confirmed) > 0 {
			return confirmed, stage, err
		}
		return nil, CommitStageNone, err
	}
	return confirmed, stage, batchErr
}

func (o *AccountingOutbox) EnqueueBatch(evs []AccountingEvent) ([]AccountingEvent, error) {
	saved, _, err := o.enqueueBatchContext(context.Background(), evs)
	return saved, err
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

func eventSessionKey(ev AccountingEvent) string {
	if ev.SessionID == "" {
		return "_nas_"
	}
	return ev.SessionID
}

// TryProcessEvent delivers events for targetID's session key in STRICT FIFO order (including
// _nas_ lifecycle events Accounting-On / Accounting-Off) up to timeout without blocking
// indefinitely behind another worker holding procMu or the directory lock.
func (o *AccountingOutbox) TryProcessEvent(cfg ClientConfig, targetID string, timeout time.Duration) (acked bool, pending bool, err error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	res := o.TryProcessEventContext(ctx, cfg, targetID)
	if res.AlreadyAbsent {
		return false, false, nil
	}
	if res.Acked && res.Committed {
		return true, false, res.CommitErr
	}
	return false, res.Pending, res.Err
}

// TryProcessEventContext delivers events for targetID's ordering key in STRICT FIFO order
// within the shared ctx deadline across procMu, o.mu, dir-lock, DNS/UDP (single attempt per
// event), and journal commit. It NEVER bypasses older pending NAS lifecycle events.
func (o *AccountingOutbox) TryProcessEventContext(ctx context.Context, cfg ClientConfig, targetID string) EventDeliveryResult {
	if targetID == "" {
		return EventDeliveryResult{Err: fmt.Errorf("missing target event ID")}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := lockMutexContext(ctx, &o.procMu); err != nil {
		return EventDeliveryResult{
			Pending: true,
			Err:     fmt.Errorf("outbox delivery worker busy; event %s remains persisted pending delivery: %w", targetID, err),
		}
	}
	defer o.procMu.Unlock()

	for {
		if err := ctx.Err(); err != nil {
			return EventDeliveryResult{Pending: true, Err: fmt.Errorf("delivery deadline expired before delivering %s: %w", targetID, err)}
		}

		// Load target and find oldest pending event for the same ordering key (strict FIFO).
		var head AccountingEvent
		var targetFound bool
		var sendFn func(ClientConfig, AccountingEvent) error
		var customSendFn bool
		var sendCtxFn func(context.Context, ClientConfig, AccountingEvent) error
		if err := lockMutexContext(ctx, &o.mu); err != nil {
			return EventDeliveryResult{Pending: true, Err: err}
		}
		sendFn = o.sendFn
		customSendFn = o.customSendFn
		sendCtxFn = o.sendCtxFn
		loadErr := db.WithDirLockContext(ctx, o.dir, outboxLockFileName, func() error {
			if lErr := o.loadLocked(); lErr != nil {
				return lErr
			}
			var targetKey string
			for _, ev := range o.events {
				if ev.ID == targetID {
					targetFound = true
					targetKey = eventSessionKey(ev)
					break
				}
			}
			if !targetFound {
				return nil
			}
			for _, ev := range o.events {
				if eventSessionKey(ev) == targetKey {
					head = ev
					break
				}
			}
			return nil
		})
		o.mu.Unlock()
		if loadErr != nil {
			return EventDeliveryResult{Pending: true, Err: loadErr}
		}
		if !targetFound {
			return EventDeliveryResult{AlreadyAbsent: true}
		}

		// Preserve strict per-key retry backoff: never retry or bypass a head event whose
		// persisted NextRetryAt is still in the future.
		if head.NextRetryAt != "" {
			if nr, pErr := time.Parse(time.RFC3339, head.NextRetryAt); pErr == nil && o.now().Before(nr) {
				return EventDeliveryResult{
					Pending: true,
					Err:     fmt.Errorf("head event %s (%s) is delayed until %s; preserving strict FIFO backoff", head.ID, head.StatusType, head.NextRetryAt),
				}
			}
		}

		// Perform strictly ONE attempt bounded by the shared ctx deadline.
		sendCfg := cfg
		if dl, hasDL := ctx.Deadline(); hasDL {
			rem := time.Until(dl)
			if rem <= 0 {
				return EventDeliveryResult{Pending: true, Err: fmt.Errorf("delivery deadline expired before sending event %s", head.ID)}
			}
			if sendCfg.Timeout <= 0 || sendCfg.Timeout > rem {
				sendCfg.Timeout = rem
			}
		}
		sendTime := o.now()
		var sendErr error
		if sendCtxFn != nil {
			sendErr = sendCtxFn(ctx, sendCfg, head)
		} else if customSendFn && sendFn != nil {
			sendErr = sendFn(sendCfg, head)
		} else {
			sendErr = SendAccountingEventContext(ctx, sendCfg, head, true)
		}

		// Persist ACK or retry metadata using the remaining context budget (with a short fallback
		// only if ctx was already canceled? No — honor the shared shutdown deadline strictly!).
		var stage CommitStage
		if err := lockMutexContext(ctx, &o.mu); err != nil {
			if sendErr == nil && head.ID == targetID {
				return EventDeliveryResult{Acked: true, Stage: CommitStageNone, Committed: false, Pending: true, Err: fmt.Errorf("event %s acknowledged by server, but ACK lock timed out: %w", targetID, err)}
			}
			return EventDeliveryResult{Pending: true, Err: err}
		}
		persistErr := db.WithDirLockContext(ctx, o.dir, outboxLockFileName, func() error {
			if lErr := o.loadLocked(); lErr != nil {
				return lErr
			}
			nextEvents := append([]AccountingEvent(nil), o.events...)
			nextState := cloneState(o.state)
			idx := -1
			for i := range nextEvents {
				if nextEvents[i].ID == head.ID {
					idx = i
					break
				}
			}
			if head.Attempts >= 1 {
				nextState.TotalRetries++
			}
			nextState.LastSentAt = sendTime.Format(time.RFC3339)
			if sendErr == nil {
				nextState.TotalAcked++
				nextState.LastAckAt = sendTime.Format(time.RFC3339)
				nextState.LastError = ""
				switch head.StatusType {
				case "Accounting-On":
					nextState.LastOnAt = sendTime.Format(time.RFC3339)
				case "Accounting-Off":
					nextState.LastOffAt = sendTime.Format(time.RFC3339)
				}
				if idx >= 0 {
					nextEvents = append(nextEvents[:idx], nextEvents[idx+1:]...)
				}
			} else {
				backoff := outboxBackoff(head.Attempts + 1)
				nextState.LastError = fmt.Sprintf("%s (%s): %v", head.StatusType, head.SessionID, sendErr)
				if idx >= 0 {
					nextEvents[idx].Attempts++
					nextEvents[idx].LastError = sendErr.Error()
					nextEvents[idx].NextRetryAt = sendTime.Add(backoff).Format(time.RFC3339)
				}
			}
			if cErr := ctx.Err(); cErr != nil {
				return cErr
			}
			var cErr error
			stage, cErr = o.commitLocked(nextEvents, nextState)
			return cErr
		})
		o.mu.Unlock()

		committed := stage.WasRenamed()
		if sendErr != nil {
			if head.ID != targetID {
				return EventDeliveryResult{
					Pending:   true,
					Stage:     stage,
					Committed: committed,
					Err:       fmt.Errorf("blocked behind older %s event (%s); preserving strict NAS FIFO order: %v", head.StatusType, head.ID, sendErr),
				}
			}
			return EventDeliveryResult{Pending: true, Stage: stage, Committed: committed, Err: sendErr}
		}

		// Head event was acknowledged by the RADIUS server.
		if head.ID == targetID {
			if committed {
				return EventDeliveryResult{
					Acked:     true,
					Stage:     stage,
					Committed: true,
					Pending:   false,
					CommitErr: persistErr,
				}
			}
			return EventDeliveryResult{
				Acked:     true,
				Stage:     stage,
				Committed: false,
				Pending:   true,
				Err:       fmt.Errorf("event %s acknowledged by server, but ACK commit failed: %w", targetID, persistErr),
			}
		}

		// An older event ahead of targetID succeeded; if committing its removal failed, stop safely.
		if persistErr != nil && !committed {
			return EventDeliveryResult{Pending: true, Stage: stage, Err: fmt.Errorf("failed committing ack for older event %s: %w", head.ID, persistErr)}
		}
	}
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
	if qActive, qReason := o.readQuarantineStatus(); qActive {
		st.Quarantined = true
		st.QuarantineReason = qReason
		st.LastError = "QUARANTINED: " + qReason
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
