package db

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// PortalSettings holds advanced captive portal UX, timeouts, branding, ToS, RFC 8910, and RADIUS options.
type PortalSettings struct {
	IdleTimeoutMin       int    `json:"idle_timeout_min"`
	KeepaliveTimeoutMin  int    `json:"keepalive_timeout_min"`
	MACCookieEnabled     bool   `json:"mac_cookie_enabled"`
	MACCookieTimeoutMin  int    `json:"mac_cookie_timeout_min"`
	TOSEnabled           bool   `json:"tos_enabled"`
	TOSText              string `json:"tos_text"`
	RedirectURL          string `json:"redirect_url"`
	Lang                 string `json:"lang"`           // en, fa, ar
	Dir                  string `json:"dir"`            // ltr, rtl
	BrandColor           string `json:"brand_color"`    // e.g. #0069d6
	BrandLogoURL         string `json:"brand_logo_url"` // optional custom logo URL/data
	WelcomeText          string `json:"welcome_text"`
	Option114Enabled     bool   `json:"option114_enabled"`
	RadiusAccounting     bool   `json:"radius_accounting"`
	BlockLANAfterQuota   bool   `json:"block_lan_after_quota"`
	AllowSambaAfterQuota bool   `json:"allow_samba_after_quota"`
	AllowNFSAfterQuota   bool   `json:"allow_nfs_after_quota"`
	CountLANTraffic      bool   `json:"count_lan_traffic"`
	LimitLANTraffic      bool   `json:"limit_lan_traffic"`
	LocalCIDRs           string `json:"local_cidrs"`
	ProxyPorts           string `json:"proxy_ports"`
}

// WalledGardenEntry allows unauthenticated access to a specific IP/CIDR, domain, or MAC.
type WalledGardenEntry struct {
	ID        int64  `json:"id"`
	Entry     string `json:"entry"`
	Kind      string `json:"kind"` // ip, domain, mac
	Comment   string `json:"comment"`
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"created_at"`
}

// Profile is a reusable MikroTik-style user/voucher bandwidth & quota plan.
type Profile struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	DownloadKbps   int    `json:"download_kbps"`
	UploadKbps     int    `json:"upload_kbps"`
	TrafficLimitMB int64  `json:"traffic_limit_mb"`
	ExpireType     string `json:"expire_type"`
	ExpireValue    int    `json:"expire_value"`
	SharedUsers    int    `json:"shared_users"`
	OutgoingIface  string `json:"outgoing_iface"`
	KillSwitch     bool   `json:"kill_switch"`
	CreatedAt      string `json:"created_at"`
}

// Voucher is a single-use / batch ticket code for captive portal onboarding.
type Voucher struct {
	ID             int64  `json:"id"`
	Code           string `json:"code"`
	ProfileID      int64  `json:"profile_id"`
	DownloadKbps   int    `json:"download_kbps"`
	UploadKbps     int    `json:"upload_kbps"`
	TrafficLimitMB int64  `json:"traffic_limit_mb"`
	ExpireType     string `json:"expire_type"`
	ExpireValue    int    `json:"expire_value"`
	SharedUsers    int    `json:"shared_users"`
	OutgoingIface  string `json:"outgoing_iface"`
	KillSwitch     bool   `json:"kill_switch"`
	Status         string `json:"status"` // unused, active, expired, exhausted, disabled
	UsedByMAC      string `json:"used_by_mac"`
	ActivatedAt    string `json:"activated_at"`
	ExpiresAt      string `json:"expires_at"`
	BatchLabel     string `json:"batch_label"`
	CreatedAt      string `json:"created_at"`
}

// MACCookie remembers authenticated MACs for automatic reconnect.
type MACCookie struct {
	MAC       string `json:"mac"`
	Username  string `json:"username"`
	ExpiresAt string `json:"expires_at"`
	CreatedAt string `json:"created_at"`
}

// Zone defines optional OPNsense-style per-interface/VLAN policy overrides.
type Zone struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Ifaces         string `json:"ifaces"` // comma-separated, e.g. br-guest,eth0.20
	Mode           string `json:"mode"`   // quota_only, captive_portal, hybrid
	GuestEnabled   bool   `json:"guest_enabled"`
	ProfileID      int64  `json:"profile_id"`
	IdleTimeoutMin int    `json:"idle_timeout_min"`
	Enabled        bool   `json:"enabled"`
	CreatedAt      string `json:"created_at"`
}

func DefaultPortalSettings() PortalSettings {
	return PortalSettings{
		IdleTimeoutMin:       0,
		KeepaliveTimeoutMin:  0,
		MACCookieEnabled:     true,
		MACCookieTimeoutMin:  1440,
		TOSEnabled:           false,
		TOSText:              "By connecting, you agree to acceptable network usage terms.",
		Lang:                 "en",
		Dir:                  "ltr",
		BrandColor:           "#0069d6",
		Option114Enabled:     false,
		RadiusAccounting:     false,
		BlockLANAfterQuota:   false,
		AllowSambaAfterQuota: true,
		AllowNFSAfterQuota:   true,
		CountLANTraffic:      false,
		LimitLANTraffic:      false,
		LocalCIDRs:           "",
		ProxyPorts:           "",
	}
}

func normalizePortalSettings(p *PortalSettings) {
	if p.IdleTimeoutMin < 0 {
		p.IdleTimeoutMin = 0
	}
	if p.KeepaliveTimeoutMin < 0 {
		p.KeepaliveTimeoutMin = 0
	}
	if p.MACCookieTimeoutMin < 0 {
		p.MACCookieTimeoutMin = 0
	}
	if p.Lang == "" {
		p.Lang = "en"
	}
	if p.Dir != "rtl" {
		p.Dir = "ltr"
	}
	if p.BrandColor == "" {
		p.BrandColor = "#0069d6"
	}
}

// --- Portal Settings ---

func (s *Store) GetPortalSettings() (*PortalSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("config.json", false, &s.cfg); err != nil {
		return nil, err
	}
	p := s.cfg.PortalSettings
	normalizePortalSettings(&p)
	return &p, nil
}

func (s *Store) UpdatePortalSettings(p *PortalSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		normalizePortalSettings(p)
		p.LocalCIDRs = strings.TrimSpace(p.LocalCIDRs)
		p.ProxyPorts = strings.TrimSpace(p.ProxyPorts)
		prev := s.cfg.PortalSettings
		s.cfg.PortalSettings = *p
		if err := s.saveJSONLocked("config.json", s.cfg, 0600); err != nil {
			s.cfg.PortalSettings = prev
			return err
		}
		return nil
	})
}

// --- Walled Garden ---

func (s *Store) ListWalledGarden() ([]WalledGardenEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("walled_garden.json", false, &s.walledGarden); err != nil {
		return nil, err
	}
	out := make([]WalledGardenEntry, len(s.walledGarden))
	copy(out, s.walledGarden)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (s *Store) CreateWalledGarden(w *WalledGardenEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("walled_garden.json", false, &s.walledGarden)
		s.syncNextIDsLocked()
		if w.CreatedAt == "" {
			w.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if w.Kind == "" {
			w.Kind = "ip"
		}
		s.cfg.NextIDs.WalledGarden++
		w.ID = s.cfg.NextIDs.WalledGarden
		s.walledGarden = append(s.walledGarden, *w)
		if err := s.saveJSONLocked("walled_garden.json", s.walledGarden, 0644); err != nil {
			s.walledGarden = s.walledGarden[:len(s.walledGarden)-1]
			return err
		}
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) SetWalledGardenEnabled(id int64, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("walled_garden.json", false, &s.walledGarden)
		for i := range s.walledGarden {
			if s.walledGarden[i].ID == id {
				prev := s.walledGarden[i].Enabled
				s.walledGarden[i].Enabled = enabled
				if err := s.saveJSONLocked("walled_garden.json", s.walledGarden, 0644); err != nil {
					s.walledGarden[i].Enabled = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}

func (s *Store) DeleteWalledGarden(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("walled_garden.json", false, &s.walledGarden)
		for i := range s.walledGarden {
			if s.walledGarden[i].ID == id {
				prev := append([]WalledGardenEntry(nil), s.walledGarden...)
				s.walledGarden = append(s.walledGarden[:i], s.walledGarden[i+1:]...)
				if err := s.saveJSONLocked("walled_garden.json", s.walledGarden, 0644); err != nil {
					s.walledGarden = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}

// --- Profiles ---

func (s *Store) ListProfiles() ([]Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("profiles.json", false, &s.profiles); err != nil {
		return nil, err
	}
	out := make([]Profile, len(s.profiles))
	copy(out, s.profiles)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) GetProfileByID(id int64) (*Profile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("profiles.json", false, &s.profiles); err != nil {
		return nil, err
	}
	for i := range s.profiles {
		if s.profiles[i].ID == id {
			cp := s.profiles[i]
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) CreateProfile(p *Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("profiles.json", false, &s.profiles)
		s.syncNextIDsLocked()
		for _, cur := range s.profiles {
			if cur.Name == p.Name {
				return fmt.Errorf("profile %q already exists", p.Name)
			}
		}
		if p.CreatedAt == "" {
			p.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if p.ExpireType == "" {
			p.ExpireType = "day"
		}
		s.cfg.NextIDs.Profiles++
		p.ID = s.cfg.NextIDs.Profiles
		s.profiles = append(s.profiles, *p)
		if err := s.saveJSONLocked("profiles.json", s.profiles, 0644); err != nil {
			s.profiles = s.profiles[:len(s.profiles)-1]
			return err
		}
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) UpdateProfile(p *Profile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("profiles.json", false, &s.profiles)
		idx := -1
		for i := range s.profiles {
			if s.profiles[i].ID == p.ID {
				idx = i
				continue
			}
			if s.profiles[i].Name == p.Name {
				return fmt.Errorf("profile %q already exists", p.Name)
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		prev := s.profiles[idx]
		s.profiles[idx] = *p
		if err := s.saveJSONLocked("profiles.json", s.profiles, 0644); err != nil {
			s.profiles[idx] = prev
			return err
		}
		return nil
	})
}

func (s *Store) DeleteProfile(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("profiles.json", false, &s.profiles)
		for i := range s.profiles {
			if s.profiles[i].ID == id {
				prev := append([]Profile(nil), s.profiles...)
				s.profiles = append(s.profiles[:i], s.profiles[i+1:]...)
				if err := s.saveJSONLocked("profiles.json", s.profiles, 0644); err != nil {
					s.profiles = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}

// --- Vouchers ---

func GenerateVoucherCode(prefix string) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	pick := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			num, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if err != nil {
				b[i] = alphabet[i%len(alphabet)]
			} else {
				b[i] = alphabet[num.Int64()]
			}
		}
		return string(b)
	}
	prefix = strings.ToUpper(strings.TrimSpace(prefix))
	if prefix == "" {
		prefix = "NP"
	}
	return fmt.Sprintf("%s-%s-%s", prefix, pick(4), pick(4))
}

func (s *Store) ListVouchers() ([]Voucher, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("vouchers.json", false, &s.vouchers); err != nil {
		return nil, err
	}
	out := make([]Voucher, len(s.vouchers))
	copy(out, s.vouchers)
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out, nil
}

func (s *Store) GetVoucherByCode(code string) (*Voucher, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("vouchers.json", false, &s.vouchers); err != nil {
		return nil, err
	}
	want := strings.ToUpper(strings.TrimSpace(code))
	for i := range s.vouchers {
		if strings.ToUpper(s.vouchers[i].Code) == want {
			cp := s.vouchers[i]
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) CreateVoucher(v *Voucher) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("vouchers.json", false, &s.vouchers)
		s.syncNextIDsLocked()
		v.Code = strings.ToUpper(strings.TrimSpace(v.Code))
		for _, cur := range s.vouchers {
			if strings.ToUpper(cur.Code) == v.Code {
				return fmt.Errorf("voucher code %q already exists", v.Code)
			}
		}
		if v.CreatedAt == "" {
			v.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if v.Status == "" {
			v.Status = "unused"
		}
		if v.ExpireType == "" {
			v.ExpireType = "day"
		}
		s.cfg.NextIDs.Vouchers++
		v.ID = s.cfg.NextIDs.Vouchers
		s.vouchers = append(s.vouchers, *v)
		if err := s.saveJSONLocked("vouchers.json", s.vouchers, 0644); err != nil {
			s.vouchers = s.vouchers[:len(s.vouchers)-1]
			return err
		}
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) UpdateVoucher(v *Voucher) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("vouchers.json", false, &s.vouchers)
		for i := range s.vouchers {
			if s.vouchers[i].ID == v.ID {
				prev := s.vouchers[i]
				s.vouchers[i].Status = v.Status
				s.vouchers[i].UsedByMAC = v.UsedByMAC
				s.vouchers[i].ActivatedAt = v.ActivatedAt
				s.vouchers[i].ExpiresAt = v.ExpiresAt
				if err := s.saveJSONLocked("vouchers.json", s.vouchers, 0644); err != nil {
					s.vouchers[i] = prev
					return err
				}
				return nil
			}
		}
		return ErrNotFound
	})
}

func (s *Store) DeleteVoucher(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("vouchers.json", false, &s.vouchers)
		for i := range s.vouchers {
			if s.vouchers[i].ID == id {
				prev := append([]Voucher(nil), s.vouchers...)
				s.vouchers = append(s.vouchers[:i], s.vouchers[i+1:]...)
				if err := s.saveJSONLocked("vouchers.json", s.vouchers, 0644); err != nil {
					s.vouchers = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}

// --- MAC Cookies ---

func (s *Store) UpsertMACCookie(mac, username string, ttlMinutes int) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" || username == "" || ttlMinutes <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("mac_cookies.json", false, &s.macCookies)
		now := time.Now().UTC()
		exp := now.Add(time.Duration(ttlMinutes) * time.Minute).Format(time.RFC3339)
		for i := range s.macCookies {
			if strings.ToLower(s.macCookies[i].MAC) == mac {
				s.macCookies[i].Username = username
				s.macCookies[i].ExpiresAt = exp
				return s.saveJSONLocked("mac_cookies.json", s.macCookies, 0600)
			}
		}
		s.macCookies = append(s.macCookies, MACCookie{
			MAC:       mac,
			Username:  username,
			ExpiresAt: exp,
			CreatedAt: now.Format(time.RFC3339),
		})
		return s.saveJSONLocked("mac_cookies.json", s.macCookies, 0600)
	})
}

func (s *Store) GetValidMACCookie(mac string) (*MACCookie, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return nil, fmt.Errorf("empty mac")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("mac_cookies.json", false, &s.macCookies); err != nil {
		return nil, err
	}
	for i := range s.macCookies {
		if strings.ToLower(s.macCookies[i].MAC) == mac {
			mc := s.macCookies[i]
			if exp, err := time.Parse(time.RFC3339, mc.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
				_ = s.withFileLock(func() error {
					s.macCookies = append(s.macCookies[:i], s.macCookies[i+1:]...)
					return s.saveJSONLocked("mac_cookies.json", s.macCookies, 0600)
				})
				return nil, fmt.Errorf("cookie expired")
			}
			return &mc, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) DeleteMACCookie(mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("mac_cookies.json", false, &s.macCookies)
		for i := range s.macCookies {
			if strings.ToLower(s.macCookies[i].MAC) == mac {
				prev := append([]MACCookie(nil), s.macCookies...)
				s.macCookies = append(s.macCookies[:i], s.macCookies[i+1:]...)
				if err := s.saveJSONLocked("mac_cookies.json", s.macCookies, 0600); err != nil {
					s.macCookies = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}

// --- Zones ---

func (s *Store) ListZones() ([]Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadIfChangedLocked("zones.json", false, &s.zones); err != nil {
		return nil, err
	}
	out := make([]Zone, len(s.zones))
	copy(out, s.zones)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) CreateZone(z *Zone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("config.json", false, &s.cfg)
		_ = s.reloadIfChangedLocked("zones.json", false, &s.zones)
		s.syncNextIDsLocked()
		for _, cur := range s.zones {
			if cur.Name == z.Name {
				return fmt.Errorf("zone %q already exists", z.Name)
			}
		}
		if z.CreatedAt == "" {
			z.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if z.Mode == "" {
			z.Mode = "captive_portal"
		}
		s.cfg.NextIDs.Zones++
		z.ID = s.cfg.NextIDs.Zones
		s.zones = append(s.zones, *z)
		if err := s.saveJSONLocked("zones.json", s.zones, 0644); err != nil {
			s.zones = s.zones[:len(s.zones)-1]
			return err
		}
		return s.saveJSONLocked("config.json", s.cfg, 0600)
	})
}

func (s *Store) UpdateZone(z *Zone) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("zones.json", false, &s.zones)
		idx := -1
		for i := range s.zones {
			if s.zones[i].ID == z.ID {
				idx = i
				continue
			}
			if s.zones[i].Name == z.Name {
				return fmt.Errorf("zone %q already exists", z.Name)
			}
		}
		if idx < 0 {
			return ErrNotFound
		}
		prev := s.zones[idx]
		s.zones[idx] = *z
		if err := s.saveJSONLocked("zones.json", s.zones, 0644); err != nil {
			s.zones[idx] = prev
			return err
		}
		return nil
	})
}

func (s *Store) DeleteZone(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.withFileLock(func() error {
		_ = s.reloadIfChangedLocked("zones.json", false, &s.zones)
		for i := range s.zones {
			if s.zones[i].ID == id {
				prev := append([]Zone(nil), s.zones...)
				s.zones = append(s.zones[:i], s.zones[i+1:]...)
				if err := s.saveJSONLocked("zones.json", s.zones, 0644); err != nil {
					s.zones = prev
					return err
				}
				return nil
			}
		}
		return nil
	})
}
