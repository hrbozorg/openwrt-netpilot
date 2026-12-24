package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"netpilot/internal/cal"
)

// ErrNotFound is returned when a requested record does not exist in the store.
var ErrNotFound = errors.New("not found")

const (
	telemetryFlushInterval = 60 * time.Second
	maxRetainedInactive    = 200
)

type User struct {
	ID              int64  `json:"id"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	MAC             string `json:"mac"`
	IP              string `json:"ip"`
	UploadKbps      int    `json:"upload_kbps"`
	DownloadKbps    int    `json:"download_kbps"`
	TrafficLimitMB  int64  `json:"traffic_limit_mb"` // 0 = unlimited
	TrafficUsedMB   int64  `json:"traffic_used_mb"`
	ExpireType      string `json:"expire_type"`     // unlimited, day, week, year, years, custom
	ExpireValue     int    `json:"expire_value"`    // e.g. 1, 2, 3
	ExpireCalendar  string `json:"expire_calendar"` // gregorian, jalali, arabic
	ExpireDate      string `json:"expire_date"`     // YYYY-MM-DD HH:MM in selected calendar
	ExpiresAt       string `json:"expires_at"`      // RFC3339 or ""
	SharedUsers     int    `json:"shared_users"`    // 0 = unlimited concurrent sessions
	OutgoingIface   string `json:"outgoing_iface"`  // "", wg0, tun0, vpn-oc0, eth2, etc.
	KillSwitch      bool   `json:"kill_switch"`
	Enabled         bool   `json:"enabled"`
	PendingApproval bool   `json:"pending_approval"`
	IsGuest         bool   `json:"is_guest"`
	CreatedAt       string `json:"created_at"`
}

type GuestConfig struct {
	Enabled         bool   `json:"enabled"`
	AllowRegister   bool   `json:"allow_register"`
	RequireApproval bool   `json:"require_approval"`
	UploadKbps      int    `json:"upload_kbps"`
	DownloadKbps    int    `json:"download_kbps"`
	TrafficLimitMB  int64  `json:"traffic_limit_mb"`
	ExpireType      string `json:"expire_type"`
	ExpireValue     int    `json:"expire_value"`
	OutgoingIface   string `json:"outgoing_iface"`
	KillSwitch      bool   `json:"kill_switch"`
}

// GlobalConfig stores default bandwidth & periodic quota applied to all devices in quota_only mode.
type GlobalConfig struct {
	Enabled        bool   `json:"enabled"`
	UploadKbps     int    `json:"upload_kbps"`
	DownloadKbps   int    `json:"download_kbps"`
	TrafficLimitMB int64  `json:"traffic_limit_mb"` // 0 = unlimited
	Period         string `json:"period"`           // hour, day, week, year, unlimited
	PeriodResetAt  string `json:"period_reset_at"`  // RFC3339 next rollover timestamp
	OutgoingIface  string `json:"outgoing_iface"`
	KillSwitch     bool   `json:"kill_switch"`
}

// Device represents an auto-discovered or admin-configured LAN/WLAN client for captive-less enforcement.
type Device struct {
	ID              int64  `json:"id"`
	Name            string `json:"name"`
	MAC             string `json:"mac"`
	IP              string `json:"ip"`
	Hostname        string `json:"hostname"`
	ClientID        string `json:"client_id"`
	DUID            string `json:"duid"`
	LeaseTime       string `json:"lease_time"` // e.g. "12h", "infinite"
	IPv6Token       string `json:"ipv6_token"` // OpenWrt hostid
	SetTag          string `json:"set_tag"`
	MatchTag        string `json:"match_tag"`
	SyncDHCP        bool   `json:"sync_dhcp"`
	Model           string `json:"model"`
	IsRandomizedMAC bool   `json:"is_randomized_mac"`
	IsStaticIP      bool   `json:"is_static_ip"`
	MatchMode       string `json:"match_mode"` // auto, mac, duid, ip, hostname
	Policy          string `json:"policy"`     // global, exempt, custom, blocked
	UploadKbps      int    `json:"upload_kbps"`
	DownloadKbps    int    `json:"download_kbps"`
	TrafficLimitMB  int64  `json:"traffic_limit_mb"`
	BytesUsed       int64  `json:"bytes_used"`
	TrafficUsedMB   int64  `json:"traffic_used_mb"`
	Period          string `json:"period"` // hour, day, week, year, unlimited
	PeriodResetAt   string `json:"period_reset_at"`
	OutgoingIface   string `json:"outgoing_iface"`
	KillSwitch      bool   `json:"kill_switch"`
	Enabled         bool   `json:"enabled"`
	Online          bool   `json:"online"`
	LastSeen        string `json:"last_seen"`
	LastNftIn       int64  `json:"-"`
	LastNftOut      int64  `json:"-"`
	CreatedAt       string `json:"created_at"`
}

// PendingCoAPolicy records an in-flight CoA policy update before kernel rules are committed,
// allowing safe recovery or rollback after a crash or restart.
type PendingCoAPolicy struct {
	PrevDownloadKbps      int    `json:"prev_download_kbps"`
	PrevUploadKbps        int    `json:"prev_upload_kbps"`
	PrevTrafficLimitBytes int64  `json:"prev_traffic_limit_bytes"`
	PrevSessionTimeoutSec int    `json:"prev_session_timeout_sec"`
	PrevIdleTimeoutSec    int    `json:"prev_idle_timeout_sec"`
	NewDownloadKbps       int    `json:"new_download_kbps"`
	NewUploadKbps         int    `json:"new_upload_kbps"`
	NewTrafficLimitBytes  int64  `json:"new_traffic_limit_bytes"`
	NewSessionTimeoutSec  int    `json:"new_session_timeout_sec"`
	NewIdleTimeoutSec     int    `json:"new_idle_timeout_sec"`
	RequestedAt           string `json:"requested_at"`
}

type Session struct {
	ID                 int64                  `json:"id"`
	AcctSessionID      string                 `json:"acct_session_id,omitempty"` // Stable RFC 2866 Acct-Session-Id
	NASIdentifier      string                 `json:"nas_identifier,omitempty"`
	NASIPAddress       string                 `json:"nas_ip_address,omitempty"`
	Username           string                 `json:"username"`
	MAC                string                 `json:"mac"`
	IP                 string                 `json:"ip"`
	BytesIn            int64                  `json:"bytes_in"`
	BytesOut           int64                  `json:"bytes_out"`
	StartedAt          string                 `json:"started_at"`
	LastSeen           string                 `json:"last_seen"`
	LastActivityAt     string                 `json:"last_activity_at"`
	Active             bool                   `json:"active"`
	AuthSource         string                 `json:"auth_source,omitempty"`          // "", local, guest, voucher, radius
	DownloadKbps       int                    `json:"download_kbps,omitempty"`        // session-level override (RADIUS Access-Accept / CoA)
	UploadKbps         int                    `json:"upload_kbps,omitempty"`          // session-level override (RADIUS Access-Accept / CoA)
	TrafficLimitBytes  int64                  `json:"traffic_limit_bytes,omitempty"`  // 64-bit limit (supports >2 GiB Gigawords)
	SessionTimeoutSec  int                    `json:"session_timeout_sec,omitempty"`  // RFC 2865 Session-Timeout
	IdleTimeoutSec     int                    `json:"idle_timeout_sec,omitempty"`     // RFC 2865 Idle-Timeout
	InterimIntervalSec int                    `json:"interim_interval_sec,omitempty"` // RFC 2869 Acct-Interim-Interval
	OutgoingIface      string                 `json:"outgoing_iface,omitempty"`       // optional Filter-Id / PBR override
	KillSwitch         bool                   `json:"kill_switch,omitempty"`
	PendingCoA         *PendingCoAPolicy      `json:"pending_coa,omitempty"`
	PendingStop        *PendingAccountingStop `json:"pending_stop,omitempty"`
}

// PendingAccountingStop records a durable intent to emit an Accounting-Stop event
// before a session is deactivated. It survives session pruning and daemon restarts
// until the Stop event is durably persisted in the Accounting Outbox.
type PendingAccountingStop struct {
	EventID        string `json:"event_id"`
	Cause          uint32 `json:"cause"`
	SessionTimeSec int    `json:"session_time_sec"`
	BytesIn        int64  `json:"bytes_in"`
	BytesOut       int64  `json:"bytes_out"`
	RequestedAt    string `json:"requested_at"`
}

// EffectiveAcctSessionID returns the stable persisted Acct-Session-Id,
// falling back deterministically to "np-<id>" for legacy sessions loaded from older stores.
func (ss Session) EffectiveAcctSessionID() string {
	if s := strings.TrimSpace(ss.AcctSessionID); s != "" {
		return s
	}
	return fmt.Sprintf("np-%d", ss.ID)
}

type idCounters struct {
	Users        int64 `json:"users"`
	Devices      int64 `json:"devices"`
	Sessions     int64 `json:"sessions"`
	WalledGarden int64 `json:"walled_garden"`
	Profiles     int64 `json:"profiles"`
	Vouchers     int64 `json:"vouchers"`
	Zones        int64 `json:"zones"`
}

type configFileData struct {
	Guest          GuestConfig    `json:"guest"`
	Global         GlobalConfig   `json:"global"`
	PortalSettings PortalSettings `json:"portal_settings"`
	NextIDs        idCounters     `json:"next_ids"`
}

type fileStamp struct {
	modTime time.Time
	size    int64
	exists  bool
}

// Store is a pure-Go, zero-dependency, atomic JSON file-backed datastore.
// Live byte counters stay in RAM and flush periodically (or on Close/Flush) to reduce router flash wear.
type Store struct {
	mu           sync.RWMutex
	dir          string
	lockPath     string
	cfg          configFileData
	users        []User
	devices      []Device
	sessions     []Session
	walledGarden []WalledGardenEntry
	profiles     []Profile
	vouchers     []Voucher
	macCookies   []MACCookie
	zones        []Zone

	stamps       map[string]fileStamp
	dirtyUsers   bool
	dirtyDevices bool
	dirtySess    bool
	lastFlush    time.Time
}

// ResolveStoreDir maps legacy `.db` paths (e.g. /etc/netpilot/netpilot.db) to a sibling data directory
// so existing UCI configs and CLI flags keep working seamlessly without SQLite.
func ResolveStoreDir(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return "/etc/netpilot/data"
	}
	if strings.EqualFold(filepath.Ext(path), ".db") {
		base := filepath.Base(path)
		if strings.EqualFold(base, "netpilot.db") {
			return filepath.Join(filepath.Dir(path), "data")
		}
		return strings.TrimSuffix(path, filepath.Ext(path)) + "-data"
	}
	return path
}

func defaultGuestConfig() GuestConfig {
	return GuestConfig{
		Enabled:         true,
		RequireApproval: true,
		UploadKbps:      1024,
		DownloadKbps:    2048,
		TrafficLimitMB:  500,
		ExpireType:      "day",
		ExpireValue:     1,
	}
}

func defaultGlobalConfig() GlobalConfig {
	return GlobalConfig{
		Enabled:        true,
		UploadKbps:     2048,
		DownloadKbps:   4096,
		TrafficLimitMB: 2000,
		Period:         "day",
	}
}

func Open(path string) (*Store, error) {
	dir := ResolveStoreDir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create store dir %s: %w", dir, err)
	}
	s := &Store{
		dir:      dir,
		lockPath: filepath.Join(dir, ".netpilot.lock"),
		stamps:   map[string]fileStamp{},
		cfg: configFileData{
			Guest:          defaultGuestConfig(),
			Global:         defaultGlobalConfig(),
			PortalSettings: DefaultPortalSettings(),
		},
		lastFlush: time.Now(),
	}
	if err := s.withFileLock(func() error {
		return s.loadAllLocked()
	}); err != nil {
		return nil, err
	}
	return s, nil
}

// Dir returns the directory holding the JSON store files.
func (s *Store) Dir() string {
	return s.dir
}

// Reload discards any pending in-memory dirty flags and reloads all JSON store files from disk.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		s.dirtyUsers = false
		s.dirtyDevices = false
		s.dirtySess = false
		return s.loadAllLocked()
	})
}

func (s *Store) Close() error {
	return s.Flush()
}

// Flush persists any debounced in-memory telemetry updates to disk atomically.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirtyUsers && !s.dirtyDevices && !s.dirtySess {
		return nil
	}
	return s.withFileLock(func() error {
		var firstErr error
		if s.dirtyUsers {
			if err := s.saveJSONLocked("users.json", s.users, 0600); err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				s.dirtyUsers = false
			}
		}
		if s.dirtyDevices {
			if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				s.dirtyDevices = false
			}
		}
		if s.dirtySess {
			s.pruneSessionsLocked()
			if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil && firstErr == nil {
				firstErr = err
			} else if err == nil {
				s.dirtySess = false
			}
		}
		if firstErr == nil {
			s.lastFlush = time.Now()
		}
		return firstErr
	})
}

func (s *Store) maybeFlushTelemetryLocked() {
	if time.Since(s.lastFlush) < telemetryFlushInterval {
		return
	}
	_ = s.withFileLock(func() error {
		if s.dirtyUsers {
			if err := s.saveJSONLocked("users.json", s.users, 0600); err == nil {
				s.dirtyUsers = false
			}
		}
		if s.dirtyDevices {
			if err := s.saveJSONLocked("devices.json", s.devices, 0644); err == nil {
				s.dirtyDevices = false
			}
		}
		if s.dirtySess {
			s.pruneSessionsLocked()
			if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err == nil {
				s.dirtySess = false
			}
		}
		s.lastFlush = time.Now()
		return nil
	})
}

var dirLockMuMap sync.Map

type dirLock struct {
	sem chan struct{} // buffered cap 1: supports ctx-cancellable acquire without goroutine leaks
}

func dirLockMutex(lockPath string) *dirLock {
	key := filepath.Clean(lockPath)
	if abs, err := filepath.Abs(key); err == nil {
		key = abs
	}
	if v, ok := dirLockMuMap.Load(key); ok {
		return v.(*dirLock)
	}
	dl := &dirLock{sem: make(chan struct{}, 1)}
	v, _ := dirLockMuMap.LoadOrStore(key, dl)
	return v.(*dirLock)
}

// WithDirLock runs fn while holding an in-process mutex and cross-process advisory file lock inside dir.
func WithDirLock(dir, lockName string, fn func() error) error {
	return WithDirLockContext(context.Background(), dir, lockName, fn)
}

// WithDirLockContext runs fn while holding both the in-process directory lock and (on Unix)
// a cross-process flock advisory lock, honoring ctx cancellation/deadlines during acquisition.
// Lock acquisition errors are never silently ignored.
func WithDirLockContext(ctx context.Context, dir, lockName string, fn func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lockPath := filepath.Join(dir, lockName)
	dl := dirLockMutex(lockPath)

	select {
	case dl.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-dl.sem }()

	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()

	if _, hasDeadline := ctx.Deadline(); !hasDeadline && ctx.Done() == nil {
		if err := lockFile(lf); err != nil {
			return fmt.Errorf("acquire flock %s: %w", lockPath, err)
		}
	} else {
		for {
			locked, lErr := tryLockFile(lf)
			if lErr != nil {
				return fmt.Errorf("acquire flock %s: %w", lockPath, lErr)
			}
			if locked {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			timer := time.NewTimer(10 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
	}
	defer func() { _ = unlockFile(lf) }()
	// Re-check context immediately after acquiring locks so expired callers never start new work.
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

func (s *Store) withFileLock(fn func() error) error {
	dl := dirLockMutex(s.lockPath)
	dl.sem <- struct{}{}
	defer func() { <-dl.sem }()
	lf, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := lockFile(lf); err != nil {
		return fmt.Errorf("acquire flock %s: %w", s.lockPath, err)
	}
	defer func() { _ = unlockFile(lf) }()
	return fn()
}

func (s *Store) filePath(name string) string {
	return filepath.Join(s.dir, name)
}

func readStamp(path string) fileStamp {
	st, err := os.Stat(path)
	if err != nil {
		return fileStamp{exists: false}
	}
	return fileStamp{modTime: st.ModTime(), size: st.Size(), exists: true}
}

func (s *Store) loadJSONLocked(name string, dst any) (exists bool, err error) {
	p := s.filePath(name)
	b, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			s.stamps[name] = fileStamp{exists: false}
			return false, nil
		}
		return false, fmt.Errorf("read %s: %w", name, err)
	}
	if len(strings.TrimSpace(string(b))) > 0 {
		if err := json.Unmarshal(b, dst); err != nil {
			return true, fmt.Errorf("parse %s: %w", name, err)
		}
	}
	s.stamps[name] = readStamp(p)
	return true, nil
}

func (s *Store) saveJSONLocked(name string, src any, perm os.FileMode) error {
	data, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	data = append(data, '\n')
	p := s.filePath(name)
	tmp, err := os.CreateTemp(s.dir, "."+name+".tmp.*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", name, err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", name, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", name, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("rename %s: %w", name, err)
	}
	ok = true
	s.stamps[name] = readStamp(p)
	return nil
}

func (s *Store) reloadIfChangedLocked(name string, dirty bool, dst any) error {
	if dirty {
		return nil
	}
	cur := readStamp(s.filePath(name))
	prev := s.stamps[name]
	if cur.exists == prev.exists && cur.size == prev.size && cur.modTime.Equal(prev.modTime) {
		return nil
	}
	_, err := s.loadJSONLocked(name, dst)
	return err
}

func (s *Store) loadAllLocked() error {
	if exists, err := s.loadJSONLocked("config.json", &s.cfg); err != nil {
		return err
	} else if !exists {
		if err := s.saveJSONLocked("config.json", s.cfg, 0600); err != nil {
			return err
		}
	}
	normalizePortalSettings(&s.cfg.PortalSettings)
	if s.cfg.Global.Period == "" {
		s.cfg.Global.Period = "day"
	}

	if _, err := s.loadJSONLocked("users.json", &s.users); err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("devices.json", &s.devices); err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("sessions.json", &s.sessions); err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("walled_garden.json", &s.walledGarden); err != nil {
		return err
	}
	profExists, err := s.loadJSONLocked("profiles.json", &s.profiles)
	if err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("vouchers.json", &s.vouchers); err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("mac_cookies.json", &s.macCookies); err != nil {
		return err
	}
	if _, err := s.loadJSONLocked("zones.json", &s.zones); err != nil {
		return err
	}

	s.syncNextIDsLocked()

	if !profExists && len(s.profiles) == 0 {
		now := time.Now().UTC().Format(time.RFC3339)
		seeds := []Profile{
			{Name: "Guest 2M", DownloadKbps: 2048, UploadKbps: 1024, TrafficLimitMB: 500, ExpireType: "day", ExpireValue: 1, SharedUsers: 1, CreatedAt: now},
			{Name: "Standard 10M", DownloadKbps: 10240, UploadKbps: 5120, TrafficLimitMB: 5000, ExpireType: "week", ExpireValue: 1, SharedUsers: 2, CreatedAt: now},
			{Name: "VIP Unlimited", DownloadKbps: 0, UploadKbps: 0, TrafficLimitMB: 0, ExpireType: "unlimited", ExpireValue: 0, SharedUsers: 0, CreatedAt: now},
		}
		for _, p := range seeds {
			s.cfg.NextIDs.Profiles++
			p.ID = s.cfg.NextIDs.Profiles
			s.profiles = append(s.profiles, p)
		}
		_ = s.saveJSONLocked("profiles.json", s.profiles, 0644)
		_ = s.saveJSONLocked("config.json", s.cfg, 0600)
	}
	return nil
}

func (s *Store) syncNextIDsLocked() {
	bump := func(cur *int64, id int64) {
		if id > *cur {
			*cur = id
		}
	}
	for _, u := range s.users {
		bump(&s.cfg.NextIDs.Users, u.ID)
	}
	for _, d := range s.devices {
		bump(&s.cfg.NextIDs.Devices, d.ID)
	}
	for _, ss := range s.sessions {
		bump(&s.cfg.NextIDs.Sessions, ss.ID)
	}
	for _, wg := range s.walledGarden {
		bump(&s.cfg.NextIDs.WalledGarden, wg.ID)
	}
	for _, p := range s.profiles {
		bump(&s.cfg.NextIDs.Profiles, p.ID)
	}
	for _, v := range s.vouchers {
		bump(&s.cfg.NextIDs.Vouchers, v.ID)
	}
	for _, z := range s.zones {
		bump(&s.cfg.NextIDs.Zones, z.ID)
	}
}

func (s *Store) pruneSessionsLocked() {
	if len(s.sessions) <= maxRetainedInactive {
		return
	}
	var active, inactive []Session
	for _, ss := range s.sessions {
		if ss.Active || ss.PendingStop != nil {
			active = append(active, ss)
		} else {
			inactive = append(inactive, ss)
		}
	}
	if len(inactive) > maxRetainedInactive {
		sort.Slice(inactive, func(i, j int) bool { return inactive[i].ID > inactive[j].ID })
		inactive = inactive[:maxRetainedInactive]
	}
	s.sessions = append(active, inactive...)
}

func ComputeExpiresAt(expireType string, expireValue int, expireCal, expireDate string) string {
	if expireType == "custom" && expireDate != "" {
		if parsed, err := cal.ParseDateTimeInCalendar(expireCal, expireDate); err == nil {
			return parsed
		}
	}
	now := time.Now().In(time.Local)
	if expireValue <= 0 {
		expireValue = 1
	}
	switch expireType {
	case "day":
		return now.AddDate(0, 0, expireValue).UTC().Format(time.RFC3339)
	case "week":
		return now.AddDate(0, 0, 7*expireValue).UTC().Format(time.RFC3339)
	case "year", "years":
		return now.AddDate(expireValue, 0, 0).UTC().Format(time.RFC3339)
	default:
		return ""
	}
}

// --- Users ---

func (s *Store) ListUsers() ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users); err != nil {
		return nil, err
	}
	out := make([]User, len(s.users))
	copy(out, s.users)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users); err != nil {
		return nil, err
	}
	for i := range s.users {
		if s.users[i].Username == username {
			u := s.users[i]
			return &u, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) GetUserByID(id int64) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users); err != nil {
		return nil, err
	}
	for i := range s.users {
		if s.users[i].ID == id {
			u := s.users[i]
			return &u, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) CreateUser(u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users)
		s.syncNextIDsLocked()
		for _, cur := range s.users {
			if cur.Username == u.Username {
				return fmt.Errorf("username %q already exists", u.Username)
			}
		}
		if u.ExpiresAt == "" && u.ExpireType != "" && u.ExpireType != "unlimited" {
			u.ExpiresAt = ComputeExpiresAt(u.ExpireType, u.ExpireValue, u.ExpireCalendar, u.ExpireDate)
		}
		if u.CreatedAt == "" {
			u.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		s.cfg.NextIDs.Users++
		u.ID = s.cfg.NextIDs.Users
		s.users = append(s.users, *u)
		if err := s.saveJSONLocked("users.json", s.users, 0600); err != nil {
			s.users = s.users[:len(s.users)-1]
			return err
		}
		s.dirtyUsers = false
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) UpdateUser(u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users)
		idx := -1
		for i := range s.users {
			if s.users[i].ID == u.ID {
				idx = i
				continue
			}
			if s.users[i].Username == u.Username {
				return fmt.Errorf("username %q already exists", u.Username)
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		if u.ExpireType == "unlimited" {
			u.ExpiresAt = ""
		} else if u.ExpiresAt == "" && u.ExpireType != "" {
			u.ExpiresAt = ComputeExpiresAt(u.ExpireType, u.ExpireValue, u.ExpireCalendar, u.ExpireDate)
		}
		prev := s.users[idx]
		s.users[idx] = *u
		if err := s.saveJSONLocked("users.json", s.users, 0600); err != nil {
			s.users[idx] = prev
			return err
		}
		s.dirtyUsers = false
		return nil
	})
}

func (s *Store) DeleteUser(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("users.json", s.dirtyUsers, &s.users)
		for i := range s.users {
			if s.users[i].ID == id {
				prev := append([]User(nil), s.users...)
				s.users = append(s.users[:i], s.users[i+1:]...)
				if err := s.saveJSONLocked("users.json", s.users, 0600); err != nil {
					s.users = prev
					return err
				}
				s.dirtyUsers = false
				return nil
			}
		}
		return nil
	})
}

// --- Guest & Global Config ---

func (s *Store) GetGuestConfig() (*GuestConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("config.json", false, &s.cfg); err != nil {
		return nil, err
	}
	g := s.cfg.Guest
	return &g, nil
}

func (s *Store) UpdateGuestConfig(g *GuestConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		prev := s.cfg.Guest
		s.cfg.Guest = *g
		if err := s.saveJSONLocked("config.json", s.cfg, 0600); err != nil {
			s.cfg.Guest = prev
			return err
		}
		return nil
	})
}

// NextPeriodReset computes the next UTC RFC3339 rollover timestamp for hour, day, week, or year periods.
func NextPeriodReset(period string, from time.Time) string {
	loc := from.In(time.Local)
	var next time.Time
	switch strings.ToLower(strings.TrimSpace(period)) {
	case "hour", "hourly":
		next = time.Date(loc.Year(), loc.Month(), loc.Day(), loc.Hour(), 0, 0, 0, loc.Location()).Add(time.Hour)
	case "day", "daily":
		next = time.Date(loc.Year(), loc.Month(), loc.Day(), 0, 0, 0, 0, loc.Location()).AddDate(0, 0, 1)
	case "week", "weekly":
		next = time.Date(loc.Year(), loc.Month(), loc.Day(), 0, 0, 0, 0, loc.Location()).AddDate(0, 0, 7)
	case "year", "yearly":
		next = time.Date(loc.Year(), loc.Month(), loc.Day(), 0, 0, 0, 0, loc.Location()).AddDate(1, 0, 0)
	default:
		return ""
	}
	return next.UTC().Format(time.RFC3339)
}

func (s *Store) GetGlobalConfig() (*GlobalConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("config.json", false, &s.cfg); err != nil {
		return nil, err
	}
	g := s.cfg.Global
	return &g, nil
}

func (s *Store) UpdateGlobalConfig(g *GlobalConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		if g.Period == "" {
			g.Period = "day"
		}
		if g.PeriodResetAt == "" && g.Period != "unlimited" {
			g.PeriodResetAt = NextPeriodReset(g.Period, time.Now())
		} else if g.Period == "unlimited" {
			g.PeriodResetAt = ""
		}
		prev := s.cfg.Global
		s.cfg.Global = *g
		if err := s.saveJSONLocked("config.json", s.cfg, 0600); err != nil {
			s.cfg.Global = prev
			return err
		}
		return nil
	})
}

// --- Sessions ---

func (s *Store) UpsertSession(username, mac, ip string) error {
	_, err := s.UpsertSessionMeta(Session{Username: username, MAC: mac, IP: ip})
	return err
}

// UpsertSessionMeta creates or updates an active session including optional RADIUS/CoA attributes.
func (s *Store) UpsertSessionMeta(meta Session) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var saved Session
	err := s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions)
		s.syncNextIDsLocked()
		now := time.Now().UTC().Format(time.RFC3339)
		macLow := strings.ToLower(strings.TrimSpace(meta.MAC))
		for i := range s.sessions {
			ss := &s.sessions[i]
			if !ss.Active {
				continue
			}
			match := (macLow != "" && strings.ToLower(ss.MAC) == macLow) || (macLow == "" && ss.IP == meta.IP)
			if match {
				ss.Username = meta.Username
				ss.IP = meta.IP
				ss.LastSeen = now
				ss.LastActivityAt = now
				ss.Active = true
				if meta.AuthSource != "" {
					ss.AuthSource = meta.AuthSource
					ss.DownloadKbps = meta.DownloadKbps
					ss.UploadKbps = meta.UploadKbps
					ss.TrafficLimitBytes = meta.TrafficLimitBytes
					ss.SessionTimeoutSec = meta.SessionTimeoutSec
					ss.IdleTimeoutSec = meta.IdleTimeoutSec
					ss.InterimIntervalSec = meta.InterimIntervalSec
					ss.OutgoingIface = meta.OutgoingIface
					ss.KillSwitch = meta.KillSwitch
				}
				if strings.TrimSpace(ss.AcctSessionID) == "" {
					if strings.TrimSpace(meta.AcctSessionID) != "" {
						ss.AcctSessionID = strings.TrimSpace(meta.AcctSessionID)
					} else {
						ss.AcctSessionID = fmt.Sprintf("np-%d", ss.ID)
					}
				}
				if strings.TrimSpace(meta.NASIdentifier) != "" {
					ss.NASIdentifier = strings.TrimSpace(meta.NASIdentifier)
				}
				if strings.TrimSpace(meta.NASIPAddress) != "" {
					ss.NASIPAddress = strings.TrimSpace(meta.NASIPAddress)
				}
				saved = *ss
				s.pruneSessionsLocked()
				if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
					return err
				}
				s.dirtySess = false
				return nil
			}
		}
		s.cfg.NextIDs.Sessions++
		meta.ID = s.cfg.NextIDs.Sessions
		if strings.TrimSpace(meta.AcctSessionID) == "" {
			meta.AcctSessionID = fmt.Sprintf("np-%d", meta.ID)
		}
		meta.StartedAt = now
		meta.LastSeen = now
		meta.LastActivityAt = now
		meta.Active = true
		s.sessions = append(s.sessions, meta)
		saved = meta
		s.pruneSessionsLocked()
		if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
			s.sessions = s.sessions[:len(s.sessions)-1]
			return err
		}
		s.dirtySess = false
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
	return saved, err
}

// SetSessionPendingCoA persists an in-flight CoA policy update before kernel enforcement runs.
func (s *Store) SetSessionPendingCoA(sessID int64, pending *PendingCoAPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions)
		for i := range s.sessions {
			if s.sessions[i].ID == sessID {
				prev := s.sessions[i].PendingCoA
				s.sessions[i].PendingCoA = pending
				if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
					s.sessions[i].PendingCoA = prev
					return err
				}
				s.dirtySess = false
				return nil
			}
		}
		return ErrNotFound
	})
}

// UpdateSessionAttributes applies live RADIUS CoA policy updates to an active session and clears PendingCoA.
func (s *Store) UpdateSessionAttributes(sessID int64, downKbps, upKbps int, limitBytes int64, sessionTimeoutSec, idleTimeoutSec int) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var updated *Session
	err := s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions)
		for i := range s.sessions {
			if s.sessions[i].ID == sessID {
				prev := s.sessions[i]
				if downKbps >= 0 {
					s.sessions[i].DownloadKbps = downKbps
				}
				if upKbps >= 0 {
					s.sessions[i].UploadKbps = upKbps
				}
				if limitBytes >= 0 {
					s.sessions[i].TrafficLimitBytes = limitBytes
				}
				if sessionTimeoutSec >= 0 {
					s.sessions[i].SessionTimeoutSec = sessionTimeoutSec
				}
				if idleTimeoutSec >= 0 {
					s.sessions[i].IdleTimeoutSec = idleTimeoutSec
				}
				s.sessions[i].PendingCoA = nil
				cp := s.sessions[i]
				if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
					s.sessions[i] = prev
					return err
				}
				updated = &cp
				s.dirtySess = false
				return nil
			}
		}
		return ErrNotFound
	})
	return updated, err
}

// GetActiveSessionByClient returns the newest active session matching client IP or MAC.
func (s *Store) GetActiveSessionByClient(ip, mac string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
		return nil, err
	}
	macLow := strings.ToLower(strings.TrimSpace(mac))
	var best *Session
	for i := range s.sessions {
		ss := &s.sessions[i]
		if !ss.Active {
			continue
		}
		if (ip != "" && ss.IP == ip) || (macLow != "" && strings.ToLower(ss.MAC) == macLow) {
			if best == nil || ss.ID > best.ID {
				cp := *ss
				best = &cp
			}
		}
	}
	if best == nil {
		return nil, ErrNotFound
	}
	return best, nil
}

func (s *Store) GetSessionByID(id int64) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
		return nil, err
	}
	for i := range s.sessions {
		if s.sessions[i].ID == id {
			cp := s.sessions[i]
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

// CountActiveSessionsByUsername counts simultaneous active sessions for a user excluding the current client.
func (s *Store) CountActiveSessionsByUsername(username, excludeMAC, excludeIP string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
		return 0, err
	}
	exMAC := strings.ToLower(strings.TrimSpace(excludeMAC))
	cnt := 0
	for _, ss := range s.sessions {
		if !ss.Active || ss.Username != username {
			continue
		}
		sameClient := (exMAC != "" && strings.ToLower(ss.MAC) == exMAC) || (excludeIP != "" && ss.IP == excludeIP)
		if !sameClient {
			cnt++
		}
	}
	return cnt, nil
}

// DeactivateClientSessions marks active sessions matching IP or MAC as inactive.
func (s *Store) DeactivateClientSessions(ip, mac string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions)
		macLow := strings.ToLower(strings.TrimSpace(mac))
		changed := false
		for i := range s.sessions {
			ss := &s.sessions[i]
			if ss.Active && ((ip != "" && ss.IP == ip) || (macLow != "" && strings.ToLower(ss.MAC) == macLow)) {
				ss.Active = false
				changed = true
			}
		}
		if !changed {
			return nil
		}
		s.pruneSessionsLocked()
		if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
			return err
		}
		s.dirtySess = false
		return nil
	})
}

func (s *Store) ListActiveSessions() ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
		return nil, err
	}
	var out []Session
	for _, ss := range s.sessions {
		if ss.Active {
			out = append(out, ss)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

// UpdateSessionTraffic updates session counters in memory and marks files dirty for debounced flush.
func (s *Store) UpdateSessionTraffic(sessID int64, username string, newIn, newOut, prevIn, prevOut int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range s.sessions {
		if s.sessions[i].ID == sessID {
			s.sessions[i].BytesIn = newIn
			s.sessions[i].BytesOut = newOut
			s.sessions[i].LastSeen = now
			if newIn > prevIn || newOut > prevOut {
				s.sessions[i].LastActivityAt = now
			}
			s.dirtySess = true
			break
		}
	}
	prevTotal := prevIn + prevOut
	newTotal := newIn + newOut
	if newTotal >= prevTotal {
		crossedMB := (newTotal / (1024 * 1024)) - (prevTotal / (1024 * 1024))
		if crossedMB > 0 {
			for i := range s.users {
				if s.users[i].Username == username {
					s.users[i].TrafficUsedMB += crossedMB
					s.dirtyUsers = true
					break
				}
			}
		}
	}
	s.maybeFlushTelemetryLocked()
	return nil
}

// SetSessionPendingStop persists or clears a durable Accounting-Stop intent on a session.
// When pending is non-nil and the session already has a PendingStop, the existing intent
// (including its deterministic EventID and snapshot counters) is preserved for idempotency.
func (s *Store) SetSessionPendingStop(sessID int64, pending *PendingAccountingStop) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
			return err
		}
		for i := range s.sessions {
			if s.sessions[i].ID == sessID {
				if pending != nil && s.sessions[i].PendingStop != nil {
					return nil
				}
				prev := s.sessions[i].PendingStop
				s.sessions[i].PendingStop = pending
				if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
					s.sessions[i].PendingStop = prev
					return err
				}
				s.dirtySess = false
				return nil
			}
		}
		return ErrNotFound
	})
}

// ListPendingStopSessions returns all sessions (active or inactive) carrying an
// unacknowledged durable PendingStop intent awaiting enqueue into the Accounting Outbox.
func (s *Store) ListPendingStopSessions() ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
		return nil, err
	}
	var out []Session
	for _, ss := range s.sessions {
		if ss.PendingStop != nil {
			out = append(out, ss)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) DeactivateSession(sessID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		if err := s.reloadIfChangedLocked("sessions.json", s.dirtySess, &s.sessions); err != nil {
			return err
		}
		for i := range s.sessions {
			if s.sessions[i].ID == sessID {
				prevActive := s.sessions[i].Active
				s.sessions[i].Active = false
				s.pruneSessionsLocked()
				if err := s.saveJSONLocked("sessions.json", s.sessions, 0644); err != nil {
					s.sessions[i].Active = prevActive
					return err
				}
				s.dirtySess = false
				return nil
			}
		}
		return nil
	})
}

// --- Devices ---

// ListDevices returns explicit policy overrides before auto-discovered global entries.
func (s *Store) ListDevices() ([]Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices); err != nil {
		return nil, err
	}
	out := make([]Device, len(s.devices))
	copy(out, s.devices)
	sort.Slice(out, func(i, j int) bool {
		pi := out[i].Policy != "global"
		pj := out[j].Policy != "global"
		if pi != pj {
			return pi
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (s *Store) GetDeviceByID(id int64) (*Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices); err != nil {
		return nil, err
	}
	for i := range s.devices {
		if s.devices[i].ID == id {
			cp := s.devices[i]
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) CreateDevice(d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices)
		s.syncNextIDsLocked()
		if d.MatchMode == "" {
			d.MatchMode = "auto"
		}
		if d.Policy == "" {
			d.Policy = "global"
		}
		if d.Period == "" {
			d.Period = "day"
		}
		if d.PeriodResetAt == "" && d.Period != "unlimited" {
			d.PeriodResetAt = NextPeriodReset(d.Period, time.Now())
		}
		if d.CreatedAt == "" {
			d.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		s.cfg.NextIDs.Devices++
		d.ID = s.cfg.NextIDs.Devices
		s.devices = append(s.devices, *d)
		if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil {
			s.devices = s.devices[:len(s.devices)-1]
			return err
		}
		s.dirtyDevices = false
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) UpdateDevice(d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices)
		if d.MatchMode == "" {
			d.MatchMode = "auto"
		}
		if d.Policy == "" {
			d.Policy = "global"
		}
		if d.Period == "" {
			d.Period = "day"
		}
		if d.Period == "unlimited" {
			d.PeriodResetAt = ""
		} else if d.PeriodResetAt == "" {
			d.PeriodResetAt = NextPeriodReset(d.Period, time.Now())
		}
		for i := range s.devices {
			if s.devices[i].ID == d.ID {
				prev := s.devices[i]
				s.devices[i] = *d
				if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil {
					s.devices[i] = prev
					return err
				}
				s.dirtyDevices = false
				return nil
			}
		}
		return ErrNotFound
	})
}

// UpdateDeviceTelemetry updates only runtime discovery/accounting fields in memory (debounced flush).
func (s *Store) UpdateDeviceTelemetry(d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.devices {
		if s.devices[i].ID == d.ID {
			cur := &s.devices[i]
			cur.Name = d.Name
			cur.MAC = d.MAC
			cur.IP = d.IP
			cur.Hostname = d.Hostname
			cur.ClientID = d.ClientID
			cur.DUID = d.DUID
			cur.LeaseTime = d.LeaseTime
			cur.IPv6Token = d.IPv6Token
			cur.SetTag = d.SetTag
			cur.MatchTag = d.MatchTag
			cur.Model = d.Model
			cur.IsRandomizedMAC = d.IsRandomizedMAC
			cur.IsStaticIP = d.IsStaticIP
			cur.BytesUsed = d.BytesUsed
			cur.TrafficUsedMB = d.TrafficUsedMB
			cur.PeriodResetAt = d.PeriodResetAt
			cur.Online = d.Online
			cur.LastSeen = d.LastSeen
			cur.LastNftIn = d.LastNftIn
			cur.LastNftOut = d.LastNftOut
			s.dirtyDevices = true
			break
		}
	}
	s.maybeFlushTelemetryLocked()
	return nil
}

func (s *Store) ResetDeviceUsage(id int64, nextReset string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices)
		for i := range s.devices {
			if s.devices[i].ID == id {
				s.devices[i].BytesUsed = 0
				s.devices[i].TrafficUsedMB = 0
				s.devices[i].PeriodResetAt = nextReset
				if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil {
					return err
				}
				s.dirtyDevices = false
				return nil
			}
		}
		return nil
	})
}

func (s *Store) ResetAllGlobalDeviceUsage(nextReset string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices)
		changed := false
		for i := range s.devices {
			if s.devices[i].Policy == "global" {
				s.devices[i].BytesUsed = 0
				s.devices[i].TrafficUsedMB = 0
				s.devices[i].PeriodResetAt = nextReset
				changed = true
			}
		}
		if !changed {
			return nil
		}
		if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil {
			return err
		}
		s.dirtyDevices = false
		return nil
	})
}

func (s *Store) DeleteDevice(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("devices.json", s.dirtyDevices, &s.devices)
		for i := range s.devices {
			if s.devices[i].ID == id {
				prev := append([]Device(nil), s.devices...)
				s.devices = append(s.devices[:i], s.devices[i+1:]...)
				if err := s.saveJSONLocked("devices.json", s.devices, 0644); err != nil {
					s.devices = prev
					return err
				}
				s.dirtyDevices = false
				return nil
			}
		}
		return nil
	})
}
