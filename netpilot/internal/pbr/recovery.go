package pbr

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultRecoveryFilePath = "/etc/netpilot/data/pbr-recovery.json"
	recoveryRecordVersion   = 1
)

// recoveryFilePath can be overridden via SetRecoveryFilePath (e.g. for custom data dirs or tests).
var recoveryFilePath = defaultRecoveryFilePath

// SetRecoveryFilePath overrides the durable PBR recovery record location.
// Passing an empty string restores the default path.
func SetRecoveryFilePath(path string) {
	mu.Lock()
	if strings.TrimSpace(path) == "" {
		recoveryFilePath = defaultRecoveryFilePath
	} else {
		recoveryFilePath = path
	}
	mu.Unlock()
}

func currentRecoveryFilePath() string {
	mu.Lock()
	p := recoveryFilePath
	mu.Unlock()
	return p
}

// recoveryRecord persists PBR ownership state and pre-NetPilot rp_filter values so a fresh
// process (e.g. `netpilot --cleanup` after an incomplete daemon exit) can detect PBR-owned
// kernel state and restore original sysctl values without relying on process-local memory.
type recoveryRecord struct {
	Version      int               `json:"version"`
	RulesActive  bool              `json:"rules_active"`
	OrigRPFilter map[string]string `json:"orig_rp_filter,omitempty"`
	UpdatedAt    string            `json:"updated_at"`
}

func isValidRPFilterValue(val string) bool {
	return val == "0" || val == "1" || val == "2"
}

func validateRecoveryRecord(rec recoveryRecord) error {
	if rec.Version != recoveryRecordVersion {
		return fmt.Errorf("unsupported pbr recovery record version %d", rec.Version)
	}
	for dev, val := range rec.OrigRPFilter {
		if strings.TrimSpace(dev) == "" {
			return errors.New("invalid pbr recovery record: empty interface name")
		}
		if !isValidRPFilterValue(val) {
			return fmt.Errorf("invalid pbr recovery record: rp_filter value %q for %s", val, dev)
		}
	}
	return nil
}

// loadRecoveryRecord loads and validates the durable recovery record.
// Returns (record, exists, err). Missing file returns (empty, false, nil).
// Corrupt JSON, unsupported version, or invalid values return an error so callers fail closed.
func loadRecoveryRecord(path string) (recoveryRecord, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return recoveryRecord{}, false, nil
		}
		return recoveryRecord{}, true, fmt.Errorf("read pbr recovery record %s: %w", filepath.Base(path), err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return recoveryRecord{}, true, fmt.Errorf("pbr recovery record %s is empty", filepath.Base(path))
	}
	var rec recoveryRecord
	if jErr := json.Unmarshal(b, &rec); jErr != nil {
		return recoveryRecord{}, true, fmt.Errorf("corrupt pbr recovery record %s: %w", filepath.Base(path), jErr)
	}
	if vErr := validateRecoveryRecord(rec); vErr != nil {
		return recoveryRecord{}, true, vErr
	}
	if rec.OrigRPFilter == nil {
		rec.OrigRPFilter = map[string]string{}
	}
	return rec, true, nil
}

// saveRecoveryRecord atomically writes rec (0600 temp file inside 0700 dir, file fsync,
// rename, POSIX directory fsync).
func saveRecoveryRecord(path string, rec recoveryRecord) error {
	rec.Version = recoveryRecordVersion
	if rec.OrigRPFilter == nil {
		rec.OrigRPFilter = map[string]string{}
	}
	if vErr := validateRecoveryRecord(rec); vErr != nil {
		return vErr
	}
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create pbr recovery dir: %w", err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pbr-recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp pbr recovery file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp pbr recovery file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp pbr recovery file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp pbr recovery file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp pbr recovery file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename pbr recovery file: %w", err)
	}
	cleanupTmp = false
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("fsync pbr recovery dir: %w", err)
	}
	return nil
}

// removeRecoveryRecord removes the recovery file and fsyncs its parent directory on POSIX.
func removeRecoveryRecord(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("remove pbr recovery record %s: %w", filepath.Base(path), err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("fsync pbr recovery dir after remove: %w", err)
	}
	return nil
}

// persistRPFilterOriginal persists the pre-NetPilot rp_filter value for dev before NetPilot
// mutates the sysctl. It never overwrites an already-saved original value for dev.
func persistRPFilterOriginal(dev, val string) error {
	if !isValidRPFilterValue(val) {
		return fmt.Errorf("invalid rp_filter value %q for %s", val, dev)
	}
	path := currentRecoveryFilePath()
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return fmt.Errorf("cannot safely persist rp_filter original for %s: %w", dev, err)
	}
	if !exists {
		rec = recoveryRecord{
			Version:      recoveryRecordVersion,
			OrigRPFilter: map[string]string{},
		}
	}
	// Never overwrite a previously saved original value with NetPilot's modified value.
	if _, already := rec.OrigRPFilter[dev]; already {
		mu.Lock()
		if _, ok := origRPFilter[dev]; !ok {
			origRPFilter[dev] = rec.OrigRPFilter[dev]
		}
		mu.Unlock()
		return nil
	}
	mu.Lock()
	for k, v := range origRPFilter {
		if _, ok := rec.OrigRPFilter[k]; !ok {
			rec.OrigRPFilter[k] = v
		}
	}
	mu.Unlock()
	rec.OrigRPFilter[dev] = val
	if err := saveRecoveryRecord(path, rec); err != nil {
		return err
	}
	mu.Lock()
	if _, ok := origRPFilter[dev]; !ok {
		origRPFilter[dev] = val
	}
	mu.Unlock()
	return nil
}

// markRulesActive persists RulesActive=true before PBR modifies nftables chains or ip rules.
func markRulesActive() error {
	path := currentRecoveryFilePath()
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return err
	}
	if exists && rec.RulesActive {
		return nil
	}
	if !exists {
		rec = recoveryRecord{
			Version:      recoveryRecordVersion,
			OrigRPFilter: map[string]string{},
		}
	}
	mu.Lock()
	for k, v := range origRPFilter {
		if _, ok := rec.OrigRPFilter[k]; !ok {
			rec.OrigRPFilter[k] = v
		}
	}
	mu.Unlock()
	rec.RulesActive = true
	return saveRecoveryRecord(path, rec)
}
