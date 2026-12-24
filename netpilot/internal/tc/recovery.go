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

// ifaceOwnership records independent root vs ingress qdisc ownership and exact
// NetPilot-created classes/filters so cleanup never destroys user-owned state.
type ifaceOwnership struct {
	RootOwned      bool     `json:"root_owned,omitempty"`
	IngressOwned   bool     `json:"ingress_owned,omitempty"`
	RootClasses    []string `json:"root_classes,omitempty"`
	RootFilters    []int    `json:"root_filters,omitempty"`
	IngressFilters []int    `json:"ingress_filters,omitempty"`
}

func (o ifaceOwnership) empty() bool {
	return !o.RootOwned && !o.IngressOwned && len(o.RootClasses) == 0 && len(o.RootFilters) == 0 && len(o.IngressFilters) == 0
}

// recoveryRecord tracks per-interface root/ingress TC ownership so a fresh cleanup
// process only inspects and removes state durably established as NetPilot-owned.
// Legacy `ifaces` entries without explicit ownership flags are treated as ambiguous
// (never blindly deleted).
type recoveryRecord struct {
	Version   int                       `json:"version"`
	Ifaces    []string                  `json:"ifaces,omitempty"`
	Entries   map[string]ifaceOwnership `json:"entries,omitempty"`
	UpdatedAt string                    `json:"updated_at"`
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
	for ifc, ent := range rec.Entries {
		if strings.TrimSpace(ifc) == "" {
			return errors.New("invalid tc recovery record: empty entry interface name")
		}
		for _, c := range ent.RootClasses {
			if strings.TrimSpace(c) == "" {
				return fmt.Errorf("invalid tc recovery record: empty class id for %s", ifc)
			}
		}
		for _, p := range ent.RootFilters {
			if p <= 0 {
				return fmt.Errorf("invalid tc recovery record: invalid root filter prio %d for %s", p, ifc)
			}
		}
		for _, p := range ent.IngressFilters {
			if p <= 0 {
				return fmt.Errorf("invalid tc recovery record: invalid ingress filter prio %d for %s", p, ifc)
			}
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
	if rec.Entries == nil {
		rec.Entries = map[string]ifaceOwnership{}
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

func mergeStrings(existing, add []string) []string {
	seen := make(map[string]bool, len(existing)+len(add))
	for _, s := range existing {
		if t := strings.TrimSpace(s); t != "" {
			seen[t] = true
		}
	}
	for _, s := range add {
		if t := strings.TrimSpace(s); t != "" {
			seen[t] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func mergeInts(existing, add []int) []int {
	seen := make(map[int]bool, len(existing)+len(add))
	for _, v := range existing {
		if v > 0 {
			seen[v] = true
		}
	}
	for _, v := range add {
		if v > 0 {
			seen[v] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]int, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

func loadOwnedEntry(iface string) (ifaceOwnership, error) {
	iface = strings.TrimSpace(iface)
	recoveryMu.Lock()
	defer recoveryMu.Unlock()
	rec, exists, err := loadRecoveryRecord(recoveryFilePath)
	if err != nil {
		return ifaceOwnership{}, err
	}
	if !exists {
		return ifaceOwnership{}, nil
	}
	return rec.Entries[iface], nil
}

func updateOwnedEntry(iface string, fn func(ent *ifaceOwnership)) error {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return nil
	}
	recoveryMu.Lock()
	defer recoveryMu.Unlock()
	path := recoveryFilePath
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return fmt.Errorf("cannot safely update tc ownership for %s: %w", iface, err)
	}
	if !exists {
		rec = recoveryRecord{Version: recoveryRecordVersion, Entries: map[string]ifaceOwnership{}}
	}
	if rec.Entries == nil {
		rec.Entries = map[string]ifaceOwnership{}
	}
	ent := rec.Entries[iface]
	fn(&ent)
	rec.Entries[iface] = ent
	return saveRecoveryRecord(path, rec)
}

func recordOwnedRoot(iface string) error {
	return updateOwnedEntry(iface, func(ent *ifaceOwnership) {
		ent.RootOwned = true
	})
}

func recordOwnedIngress(iface string) error {
	return updateOwnedEntry(iface, func(ent *ifaceOwnership) {
		ent.IngressOwned = true
	})
}

func recordRootArtifacts(iface string, classes []string, filterPrios []int) error {
	return updateOwnedEntry(iface, func(ent *ifaceOwnership) {
		ent.RootClasses = mergeStrings(ent.RootClasses, classes)
		ent.RootFilters = mergeInts(ent.RootFilters, filterPrios)
	})
}

func recordIngressArtifacts(iface string, filterPrios []int) error {
	return updateOwnedEntry(iface, func(ent *ifaceOwnership) {
		ent.IngressFilters = mergeInts(ent.IngressFilters, filterPrios)
	})
}
