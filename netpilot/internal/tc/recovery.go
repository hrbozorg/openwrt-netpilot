package tc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultRecoveryFilePath = "/etc/netpilot/data/tc-recovery.json"
	recoveryRecordVersion   = 1
)

var (
	recoveryMu       sync.Mutex
	recoveryFilePath = defaultRecoveryFilePath
)

// SetRecoveryFilePath overrides the durable TC recovery inventory location.
// Passing an empty string restores the default path.
func SetRecoveryFilePath(path string) {
	recoveryMu.Lock()
	if strings.TrimSpace(path) == "" {
		recoveryFilePath = defaultRecoveryFilePath
	} else {
		recoveryFilePath = path
	}
	recoveryMu.Unlock()
}

func currentRecoveryFilePath() string {
	recoveryMu.Lock()
	p := recoveryFilePath
	recoveryMu.Unlock()
	return p
}

// recoveryRecord tracks interfaces where NetPilot installed root HTB or ingress qdiscs
// so a fresh cleanup process inspects them even if removed from the active UCI config.
type recoveryRecord struct {
	Version   int      `json:"version"`
	Ifaces    []string `json:"ifaces,omitempty"`
	UpdatedAt string   `json:"updated_at"`
}

func validateRecoveryRecord(rec recoveryRecord) error {
	if rec.Version != recoveryRecordVersion {
		return fmt.Errorf("unsupported tc recovery record version %d", rec.Version)
	}
	for _, ifc := range rec.Ifaces {
		if strings.TrimSpace(ifc) == "" {
			return errors.New("invalid tc recovery record: empty interface name")
		}
	}
	return nil
}

func loadRecoveryRecord(path string) (recoveryRecord, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return recoveryRecord{}, false, nil
		}
		return recoveryRecord{}, true, fmt.Errorf("read tc recovery record %s: %w", filepath.Base(path), err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return recoveryRecord{}, true, fmt.Errorf("tc recovery record %s is empty", filepath.Base(path))
	}
	var rec recoveryRecord
	if jErr := json.Unmarshal(b, &rec); jErr != nil {
		return recoveryRecord{}, true, fmt.Errorf("corrupt tc recovery record %s: %w", filepath.Base(path), jErr)
	}
	if vErr := validateRecoveryRecord(rec); vErr != nil {
		return recoveryRecord{}, true, vErr
	}
	return rec, true, nil
}

func saveRecoveryRecord(path string, rec recoveryRecord) error {
	rec.Version = recoveryRecordVersion
	if vErr := validateRecoveryRecord(rec); vErr != nil {
		return vErr
	}
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create tc recovery dir: %w", err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tc-recovery-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp tc recovery file: %w", err)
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
		return fmt.Errorf("chmod temp tc recovery file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp tc recovery file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp tc recovery file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp tc recovery file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename tc recovery file: %w", err)
	}
	cleanupTmp = false
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("fsync tc recovery dir: %w", err)
	}
	return nil
}

func removeRecoveryRecord(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("remove tc recovery record %s: %w", filepath.Base(path), err)
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("fsync tc recovery dir after remove: %w", err)
	}
	return nil
}

// recordOwnedInterface durably records iface before NetPilot attaches root HTB or ingress qdiscs.
func recordOwnedInterface(iface string) error {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return nil
	}
	recoveryMu.Lock()
	defer recoveryMu.Unlock()
	path := recoveryFilePath
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return fmt.Errorf("cannot safely record tc ownership for %s: %w", iface, err)
	}
	for _, existing := range rec.Ifaces {
		if existing == iface {
			return nil
		}
	}
	if !exists {
		rec = recoveryRecord{Version: recoveryRecordVersion}
	}
	rec.Ifaces = append(rec.Ifaces, iface)
	sort.Strings(rec.Ifaces)
	return saveRecoveryRecord(path, rec)
}
