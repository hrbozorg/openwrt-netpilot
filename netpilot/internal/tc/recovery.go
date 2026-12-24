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
	linuxIfNameMaxLen       = 15 // Linux IFNAMSIZ - 1
)

var (
	recoveryMu       sync.Mutex
	recoveryFilePath = defaultRecoveryFilePath
)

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
// NetPilot-created classes/filters (including per-IP and per-purpose allocations)
// so updates and cleanup never overwrite or destroy user-owned state.
type ifaceOwnership struct {
	RootOwned        bool              `json:"root_owned,omitempty"`
	IngressOwned     bool              `json:"ingress_owned,omitempty"`
	RootClasses      []string          `json:"root_classes,omitempty"`
	RootFilters      []int             `json:"root_filters,omitempty"`
	IngressFilters   []int             `json:"ingress_filters,omitempty"`
	DefaultRootClass string            `json:"default_root_class,omitempty"`
	IPRootClass      map[string]string `json:"ip_root_class,omitempty"`
	IPRootFilter     map[string]int    `json:"ip_root_filter,omitempty"`
	IPIngressFilter  map[string]int    `json:"ip_ingress_filter,omitempty"`
	RootServicePrios map[string]int    `json:"root_service_prios,omitempty"`
	IngServicePrios  map[string]int    `json:"ing_service_prios,omitempty"`
	RootLANBypass    map[string]int    `json:"root_lan_bypass,omitempty"`
	IngLANBypass     map[string]int    `json:"ing_lan_bypass,omitempty"`
}

func (o ifaceOwnership) empty() bool {
	return !o.RootOwned && !o.IngressOwned &&
		len(o.RootClasses) == 0 && len(o.RootFilters) == 0 && len(o.IngressFilters) == 0 &&
		o.DefaultRootClass == "" &&
		len(o.IPRootClass) == 0 && len(o.IPRootFilter) == 0 && len(o.IPIngressFilter) == 0 &&
		len(o.RootServicePrios) == 0 && len(o.IngServicePrios) == 0 &&
		len(o.RootLANBypass) == 0 && len(o.IngLANBypass) == 0
}

func (o ifaceOwnership) ownedRootClassSet() map[string]bool {
	out := map[string]bool{}
	for _, c := range o.RootClasses {
		if t := strings.ToLower(strings.TrimSpace(c)); t != "" {
			out[t] = true
		}
	}
	if o.DefaultRootClass != "" {
		out[strings.ToLower(o.DefaultRootClass)] = true
	}
	for _, c := range o.IPRootClass {
		if t := strings.ToLower(strings.TrimSpace(c)); t != "" {
			out[t] = true
		}
	}
	return out
}

func (o ifaceOwnership) ownedRootPrioSet() map[int]bool {
	out := map[int]bool{}
	for _, p := range o.RootFilters {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.IPRootFilter {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.RootServicePrios {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.RootLANBypass {
		if p > 0 {
			out[p] = true
		}
	}
	return out
}

func (o ifaceOwnership) ownedIngressPrioSet() map[int]bool {
	out := map[int]bool{}
	for _, p := range o.IngressFilters {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.IPIngressFilter {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.IngServicePrios {
		if p > 0 {
			out[p] = true
		}
	}
	for _, p := range o.IngLANBypass {
		if p > 0 {
			out[p] = true
		}
	}
	return out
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

func validatePrioMap(m map[string]int, label, ifc string) error {
	for k, p := range m {
		if strings.TrimSpace(k) == "" || p <= 0 || p > 65535 {
			return fmt.Errorf("invalid tc recovery record: invalid %s entry (%q -> %d) for %s", label, k, p, ifc)
		}
	}
	return nil
}

func validateRecoveryRecord(rec recoveryRecord) error {
	if rec.Version != recoveryRecordVersion {
		return fmt.Errorf("unsupported tc recovery record version %d", rec.Version)
	}
	for _, ifc := range rec.Ifaces {
		if !isValidLinuxIfaceName(ifc) {
			return fmt.Errorf("invalid tc recovery record: invalid interface name %q", ifc)
		}
	}
	for ifc, ent := range rec.Entries {
		if !isValidLinuxIfaceName(ifc) {
			return fmt.Errorf("invalid tc recovery record: invalid entry interface name %q", ifc)
		}
		for _, c := range ent.RootClasses {
			if strings.TrimSpace(c) == "" {
				return fmt.Errorf("invalid tc recovery record: empty class id for %s", ifc)
			}
		}
		for _, p := range ent.RootFilters {
			if p <= 0 || p > 65535 {
				return fmt.Errorf("invalid tc recovery record: invalid root filter prio %d for %s", p, ifc)
			}
		}
		for _, p := range ent.IngressFilters {
			if p <= 0 || p > 65535 {
				return fmt.Errorf("invalid tc recovery record: invalid ingress filter prio %d for %s", p, ifc)
			}
		}
		for ip, cls := range ent.IPRootClass {
			if strings.TrimSpace(ip) == "" || strings.TrimSpace(cls) == "" {
				return fmt.Errorf("invalid tc recovery record: invalid ip_root_class (%q -> %q) for %s", ip, cls, ifc)
			}
		}
		if err := validatePrioMap(ent.IPRootFilter, "ip_root_filter", ifc); err != nil {
			return err
		}
		if err := validatePrioMap(ent.IPIngressFilter, "ip_ingress_filter", ifc); err != nil {
			return err
		}
		if err := validatePrioMap(ent.RootServicePrios, "root_service_prios", ifc); err != nil {
			return err
		}
		if err := validatePrioMap(ent.IngServicePrios, "ing_service_prios", ifc); err != nil {
			return err
		}
		if err := validatePrioMap(ent.RootLANBypass, "root_lan_bypass", ifc); err != nil {
			return err
		}
		if err := validatePrioMap(ent.IngLANBypass, "ing_lan_bypass", ifc); err != nil {
			return err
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

func removeIntVal(list []int, target int) []int {
	var out []int
	for _, v := range list {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}

func removeStringVal(list []string, target string) []string {
	var out []string
	for _, s := range list {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

func loadOwnedEntry(iface string) (ifaceOwnership, error) {
	if !isValidLinuxIfaceName(iface) {
		return ifaceOwnership{}, fmt.Errorf("invalid Linux interface name %q", iface)
	}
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
	if !isValidLinuxIfaceName(iface) {
		return fmt.Errorf("invalid Linux interface name %q", iface)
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
	if ent.empty() {
		delete(rec.Entries, iface)
		if len(rec.Entries) == 0 && len(rec.Ifaces) == 0 {
			if exists {
				return removeRecoveryRecord(path)
			}
			return nil
		}
	} else {
		rec.Entries[iface] = ent
	}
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
