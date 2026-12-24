package pbr

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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

// recoveryRecord persists PBR ownership state, NetPilot-owned route-table IDs, and
// pre-NetPilot rp_filter values so a fresh process (e.g. `netpilot --cleanup` after an
// incomplete daemon exit) can detect PBR-owned kernel state, retry flushing tables even
// after policy rules are deleted, and restore original sysctl values.
type recoveryRecord struct {
	Version      int               `json:"version"`
	RulesActive  bool              `json:"rules_active"`
	DevTables    map[string]int    `json:"dev_tables,omitempty"`
	RouteTables  []int             `json:"route_tables,omitempty"`
	OrigRPFilter map[string]string `json:"orig_rp_filter,omitempty"`
	UpdatedAt    string            `json:"updated_at"`
}

func isValidRPFilterValue(val string) bool {
	return val == "0" || val == "1" || val == "2"
}

func isValidNetPilotTableID(tid int) bool {
	// Never allow Linux reserved routing tables: 253 (default), 254 (main), 255 (local).
	if tid == 253 || tid == 254 || tid == 255 {
		return false
	}
	return tid >= baseTable+1 && tid <= baseTable+90
}

func parseNetPilotTableID(raw string) (int, bool) {
	tid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || !isValidNetPilotTableID(tid) {
		return 0, false
	}
	return tid, true
}

const linuxIfNameMaxLen = 15 // Linux IFNAMSIZ - 1

// isValidLinuxIfaceName validates persisted interface names against Linux IFNAMSIZ
// and character safety rules without rejecting valid names (e.g. br-lan, eth0.2160, wg0, pppoe-wan).
func isValidLinuxIfaceName(name string) bool {
	if name == "" || len(name) > linuxIfNameMaxLen || name != strings.TrimSpace(name) {
		return false
	}
	if name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' {
			return false
		}
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '.' && c != '_' && c != '-' && c != ':' && c != '@' {
			return false
		}
	}
	return true
}

func validateRecoveryRecord(rec recoveryRecord) error {
	if rec.Version != recoveryRecordVersion {
		return fmt.Errorf("unsupported pbr recovery record version %d", rec.Version)
	}
	for dev, val := range rec.OrigRPFilter {
		if !isValidLinuxIfaceName(dev) {
			return fmt.Errorf("invalid pbr recovery record: invalid interface name %q", dev)
		}
		if !isValidRPFilterValue(val) {
			return fmt.Errorf("invalid pbr recovery record: rp_filter value %q for %s", val, dev)
		}
	}
	for _, tid := range rec.RouteTables {
		if !isValidNetPilotTableID(tid) {
			return fmt.Errorf("invalid pbr recovery record: route table id %d outside NetPilot range (%d-%d, excl. 253-255)", tid, baseTable+1, baseTable+90)
		}
	}
	seenDevTable := map[int]string{}
	for dev, tid := range rec.DevTables {
		if !isValidLinuxIfaceName(dev) {
			return fmt.Errorf("invalid pbr recovery record: invalid dev_tables interface name %q", dev)
		}
		if !isValidNetPilotTableID(tid) {
			return fmt.Errorf("invalid pbr recovery record: dev_tables[%s]=%d outside NetPilot range (%d-%d, excl. 253-255)", dev, tid, baseTable+1, baseTable+90)
		}
		if prev, dup := seenDevTable[tid]; dup {
			return fmt.Errorf("invalid pbr recovery record: duplicate table id %d assigned to %s and %s", tid, prev, dev)
		}
		seenDevTable[tid] = dev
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
	if rec.DevTables == nil {
		rec.DevTables = map[string]int{}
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
	if rec.DevTables == nil {
		rec.DevTables = map[string]int{}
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

// persistDevTableMapping atomically records dev -> tid (and keeps route_tables synchronized).
func persistDevTableMapping(dev string, tid int) error {
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return errors.New("empty PBR device name")
	}
	if !isValidNetPilotTableID(tid) {
		return fmt.Errorf("refusing to persist invalid PBR route table id %d for %s", tid, dev)
	}
	path := currentRecoveryFilePath()
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return err
	}
	if !exists {
		rec = recoveryRecord{
			Version:      recoveryRecordVersion,
			DevTables:    map[string]int{},
			OrigRPFilter: map[string]string{},
		}
	}
	if prev, ok := rec.DevTables[dev]; ok && prev != tid {
		return fmt.Errorf("PBR device %s already durably mapped to table %d (refusing to reassign to %d)", dev, prev, tid)
	}
	for other, otherTID := range rec.DevTables {
		if other != dev && otherTID == tid {
			return fmt.Errorf("PBR route table %d already owned by %s (refusing to reuse for %s)", tid, other, dev)
		}
	}
	rec.DevTables[dev] = tid
	seen := map[int]bool{tid: true}
	for _, existing := range rec.RouteTables {
		seen[existing] = true
	}
	for _, mappedTID := range rec.DevTables {
		seen[mappedTID] = true
	}
	tables := make([]int, 0, len(seen))
	for id := range seen {
		tables = append(tables, id)
	}
	sort.Ints(tables)
	rec.RouteTables = tables
	rec.RulesActive = true
	mu.Lock()
	for k, v := range origRPFilter {
		if _, ok := rec.OrigRPFilter[k]; !ok {
			rec.OrigRPFilter[k] = v
		}
	}
	mu.Unlock()
	return saveRecoveryRecord(path, rec)
}

// persistRouteTableID durably records a NetPilot-owned route-table ID BEFORE NetPilot
// creates or modifies routes in that table.
func persistRouteTableID(tid int) error {
	if !isValidNetPilotTableID(tid) {
		return fmt.Errorf("refusing to persist out-of-range PBR route table id %d", tid)
	}
	path := currentRecoveryFilePath()
	rec, exists, err := loadRecoveryRecord(path)
	if err != nil {
		return err
	}
	if !exists {
		rec = recoveryRecord{
			Version:      recoveryRecordVersion,
			OrigRPFilter: map[string]string{},
		}
	}
	for _, existing := range rec.RouteTables {
		if existing == tid && rec.RulesActive {
			return nil
		}
	}
	seen := map[int]bool{tid: true}
	for _, existing := range rec.RouteTables {
		seen[existing] = true
	}
	tables := make([]int, 0, len(seen))
	for id := range seen {
		tables = append(tables, id)
	}
	sort.Ints(tables)
	rec.RouteTables = tables
	rec.RulesActive = true
	mu.Lock()
	for k, v := range origRPFilter {
		if _, ok := rec.OrigRPFilter[k]; !ok {
			rec.OrigRPFilter[k] = v
		}
	}
	mu.Unlock()
	return saveRecoveryRecord(path, rec)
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
