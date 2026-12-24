package uci

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpilot/internal/db"
)

// SystemInfo holds OpenWrt router identity metadata from /etc/config/system.
type SystemInfo struct {
	Hostname    string `json:"hostname"`
	Description string `json:"description"`
}

type Config struct {
	Enabled              bool            `json:"enabled"`
	Mode                 string          `json:"mode"` // quota_only, captive_portal, hybrid
	Listen               string          `json:"listen"`
	TLSListen            string          `json:"tls_listen"`
	Ifaces               []string        `json:"ifaces"`
	DefaultOutgoing      string          `json:"default_outgoing"`
	DefaultKillSwitch    bool            `json:"default_kill_switch"`
	DBPath               string          `json:"db_path"`
	CertDir              string          `json:"cert_dir"`
	ThemeDir             string          `json:"theme_dir"`
	RadiusMode           string          `json:"radius_mode"` // off, managed, external
	RadiusServer         string          `json:"radius_server"`
	RadiusAcctServer     string          `json:"radius_acct_server"`
	RadiusAuthPort       int             `json:"radius_auth_port"`
	RadiusAcctPort       int             `json:"radius_acct_port"`
	RadiusCoAListen      string          `json:"radius_coa_listen"`
	RadiusCoAClients     string          `json:"radius_coa_clients"`
	RadiusNASID          string          `json:"radius_nas_id"`
	RadiusNASIP          string          `json:"radius_nas_ip"`
	RadiusSecret         string          `json:"radius_secret"`
	RadiusRequireMsgAuth bool            `json:"radius_require_msg_auth"`
	RadiusAcctOnOff      bool            `json:"radius_acct_on_off"`
	Guest                db.GuestConfig  `json:"guest"`
	Global               db.GlobalConfig `json:"global"`
}

// NormalizeRadiusMode clamps radius_mode to off, managed, or external (default off).
func NormalizeRadiusMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "managed":
		return "managed"
	case "external":
		return "external"
	default:
		return "off"
	}
}

func DefaultConfig() Config {
	return Config{
		Enabled:              false,
		Mode:                 "quota_only",
		Listen:               ":8085",
		TLSListen:            ":8443",
		Ifaces:               []string{"br-lan"},
		DBPath:               "/etc/netpilot/netpilot.db",
		CertDir:              "/etc/netpilot/certs",
		ThemeDir:             "/etc/netpilot/theme",
		RadiusMode:           "off",
		RadiusServer:         "127.0.0.1",
		RadiusAcctServer:     "",
		RadiusAuthPort:       1812,
		RadiusAcctPort:       1813,
		RadiusCoAListen:      "127.0.0.1:3799",
		RadiusCoAClients:     "",
		RadiusNASID:          "netpilot",
		RadiusNASIP:          "",
		RadiusSecret:         "",
		RadiusRequireMsgAuth: true,
		RadiusAcctOnOff:      false,
		Guest: db.GuestConfig{
			Enabled:         true,
			RequireApproval: true,
			DownloadKbps:    2048,
			UploadKbps:      1024,
			TrafficLimitMB:  500,
			ExpireType:      "day",
			ExpireValue:     1,
		},
		Global: db.GlobalConfig{
			Enabled:        true,
			DownloadKbps:   4096,
			UploadKbps:     2048,
			TrafficLimitMB: 2000,
			Period:         "day",
		},
	}
}

// Load reads /etc/config/netpilot via `uci show netpilot` (falling back to file parsing).
func Load(pkg string) Config {
	if pkg == "" {
		pkg = "netpilot"
	}
	cfg := DefaultConfig()
	out, err := exec.Command("uci", "-q", "show", pkg).Output()
	if err == nil && len(out) > 0 {
		parseUCIShow(string(out), &cfg)
		return cfg
	}
	if data, err := os.ReadFile("/etc/config/" + pkg); err == nil {
		parseUCIFile(string(data), &cfg)
	}
	return cfg
}

func parseUCIShow(text string, cfg *Config) {
	var ifaces []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := line[:eq]
		val := strings.Trim(line[eq+1:], "'\"")
		switch key {
		case "netpilot.main.enabled":
			cfg.Enabled = val == "1" || val == "true"
		case "netpilot.main.mode":
			if val != "" {
				cfg.Mode = val
			}
		case "netpilot.main.listen":
			if val != "" {
				cfg.Listen = val
			}
		case "netpilot.main.tls_listen":
			if val != "" {
				cfg.TLSListen = val
			}
		case "netpilot.main.iface":
			for _, p := range strings.Fields(val) {
				p = strings.Trim(p, "'\"")
				if p != "" {
					ifaces = append(ifaces, p)
				}
			}
		case "netpilot.main.db_path":
			if val != "" {
				cfg.DBPath = val
			}
		case "netpilot.main.cert_dir":
			if val != "" {
				cfg.CertDir = val
			}
		case "netpilot.main.theme_dir":
			if val != "" {
				cfg.ThemeDir = val
			}
		case "netpilot.main.radius_mode":
			cfg.RadiusMode = NormalizeRadiusMode(val)
		case "netpilot.main.radius_server":
			if val != "" {
				cfg.RadiusServer = val
			}
		case "netpilot.main.radius_acct_server":
			cfg.RadiusAcctServer = val
		case "netpilot.main.radius_auth_port":
			if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
				cfg.RadiusAuthPort = n
			}
		case "netpilot.main.radius_acct_port":
			if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
				cfg.RadiusAcctPort = n
			}
		case "netpilot.main.radius_coa_listen":
			cfg.RadiusCoAListen = val
		case "netpilot.main.radius_coa_clients":
			cfg.RadiusCoAClients = val
		case "netpilot.main.radius_nas_id":
			if val != "" {
				cfg.RadiusNASID = val
			}
		case "netpilot.main.radius_nas_ip":
			cfg.RadiusNASIP = val
		case "netpilot.main.radius_secret":
			if val != "" {
				cfg.RadiusSecret = val
			}
		case "netpilot.main.radius_require_msg_auth":
			cfg.RadiusRequireMsgAuth = val == "1" || val == "true"
		case "netpilot.main.radius_acct_on_off":
			cfg.RadiusAcctOnOff = val == "1" || val == "true"
		case "netpilot.main.default_outgoing":
			cfg.DefaultOutgoing = val
		case "netpilot.main.default_kill_switch":
			cfg.DefaultKillSwitch = val == "1" || val == "true"
		case "netpilot.guest.enabled":
			cfg.Guest.Enabled = val == "1" || val == "true"
		case "netpilot.guest.allow_register":
			cfg.Guest.AllowRegister = val == "1" || val == "true"
		case "netpilot.guest.require_approval":
			cfg.Guest.RequireApproval = val == "1" || val == "true"
		case "netpilot.guest.download_kbps":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.Guest.DownloadKbps = n
			}
		case "netpilot.guest.upload_kbps":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.Guest.UploadKbps = n
			}
		case "netpilot.guest.traffic_limit_mb":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				cfg.Guest.TrafficLimitMB = n
			}
		case "netpilot.guest.expire_type":
			if val != "" {
				cfg.Guest.ExpireType = val
			}
		case "netpilot.guest.expire_value":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.Guest.ExpireValue = n
			}
		case "netpilot.guest.outgoing_iface":
			cfg.Guest.OutgoingIface = val
		case "netpilot.guest.kill_switch":
			cfg.Guest.KillSwitch = val == "1" || val == "true"
		case "netpilot.global.enabled":
			cfg.Global.Enabled = val == "1" || val == "true"
		case "netpilot.global.download_kbps":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.Global.DownloadKbps = n
			}
		case "netpilot.global.upload_kbps":
			if n, err := strconv.Atoi(val); err == nil {
				cfg.Global.UploadKbps = n
			}
		case "netpilot.global.traffic_limit_mb":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				cfg.Global.TrafficLimitMB = n
			}
		case "netpilot.global.period":
			if val != "" {
				cfg.Global.Period = val
			}
		case "netpilot.global.outgoing_iface":
			cfg.Global.OutgoingIface = val
		case "netpilot.global.kill_switch":
			cfg.Global.KillSwitch = val == "1" || val == "true"
		}
	}
	if len(ifaces) > 0 {
		cfg.Ifaces = ifaces
	}
}

func parseUCIFile(text string, cfg *Config) {
	var curSection string
	var ifaces []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "config":
			if len(fields) >= 3 {
				curSection = strings.Trim(fields[2], "'\"")
			}
		case "option", "list":
			if len(fields) < 3 {
				continue
			}
			opt := fields[1]
			val := strings.Trim(fields[2], "'\"")
			if curSection == "main" {
				switch opt {
				case "enabled":
					cfg.Enabled = val == "1"
				case "mode":
					cfg.Mode = val
				case "listen":
					cfg.Listen = val
				case "tls_listen":
					cfg.TLSListen = val
				case "iface":
					ifaces = append(ifaces, val)
				case "db_path":
					cfg.DBPath = val
				case "cert_dir":
					cfg.CertDir = val
				case "theme_dir":
					cfg.ThemeDir = val
				case "radius_mode":
					cfg.RadiusMode = NormalizeRadiusMode(val)
				case "radius_server":
					if val != "" {
						cfg.RadiusServer = val
					}
				case "radius_acct_server":
					cfg.RadiusAcctServer = val
				case "radius_auth_port":
					if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
						cfg.RadiusAuthPort = n
					}
				case "radius_acct_port":
					if n, err := strconv.Atoi(val); err == nil && n > 0 && n <= 65535 {
						cfg.RadiusAcctPort = n
					}
				case "radius_coa_listen":
					cfg.RadiusCoAListen = val
				case "radius_coa_clients":
					cfg.RadiusCoAClients = val
				case "radius_nas_id":
					if val != "" {
						cfg.RadiusNASID = val
					}
				case "radius_nas_ip":
					cfg.RadiusNASIP = val
				case "radius_secret":
					cfg.RadiusSecret = val
				case "radius_require_msg_auth":
					cfg.RadiusRequireMsgAuth = val == "1" || val == "true"
				case "radius_acct_on_off":
					cfg.RadiusAcctOnOff = val == "1" || val == "true"
				case "default_outgoing":
					cfg.DefaultOutgoing = val
				case "default_kill_switch":
					cfg.DefaultKillSwitch = val == "1"
				}
			} else if curSection == "guest" {
				switch opt {
				case "enabled":
					cfg.Guest.Enabled = val == "1"
				case "allow_register":
					cfg.Guest.AllowRegister = val == "1"
				case "require_approval":
					cfg.Guest.RequireApproval = val == "1"
				case "download_kbps":
					cfg.Guest.DownloadKbps, _ = strconv.Atoi(val)
				case "upload_kbps":
					cfg.Guest.UploadKbps, _ = strconv.Atoi(val)
				case "traffic_limit_mb":
					cfg.Guest.TrafficLimitMB, _ = strconv.ParseInt(val, 10, 64)
				case "expire_type":
					cfg.Guest.ExpireType = val
				case "expire_value":
					cfg.Guest.ExpireValue, _ = strconv.Atoi(val)
				case "outgoing_iface":
					cfg.Guest.OutgoingIface = val
				case "kill_switch":
					cfg.Guest.KillSwitch = val == "1"
				}
			} else if curSection == "global" {
				switch opt {
				case "enabled":
					cfg.Global.Enabled = val == "1"
				case "download_kbps":
					cfg.Global.DownloadKbps, _ = strconv.Atoi(val)
				case "upload_kbps":
					cfg.Global.UploadKbps, _ = strconv.Atoi(val)
				case "traffic_limit_mb":
					cfg.Global.TrafficLimitMB, _ = strconv.ParseInt(val, 10, 64)
				case "period":
					cfg.Global.Period = val
				case "outgoing_iface":
					cfg.Global.OutgoingIface = val
				case "kill_switch":
					cfg.Global.KillSwitch = val == "1"
				}
			}
		}
	}
	if len(ifaces) > 0 {
		cfg.Ifaces = ifaces
	}
}

// SaveMain persists main UCI options and interface list via `uci` CLI and commits.
func SaveMain(pkg string, cfg Config) error {
	if pkg == "" {
		pkg = "netpilot"
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	_ = exec.Command("uci", "set", pkg+".main=netpilot").Run()
	_ = exec.Command("uci", "set", pkg+".main.enabled="+boolStr(cfg.Enabled)).Run()
	if cfg.Mode != "" {
		_ = exec.Command("uci", "set", pkg+".main.mode="+cfg.Mode).Run()
	}
	if cfg.Listen != "" {
		_ = exec.Command("uci", "set", pkg+".main.listen="+cfg.Listen).Run()
	}
	if cfg.TLSListen != "" {
		_ = exec.Command("uci", "set", pkg+".main.tls_listen="+cfg.TLSListen).Run()
	}
	_ = exec.Command("uci", "set", pkg+".main.radius_mode="+NormalizeRadiusMode(cfg.RadiusMode)).Run()
	if cfg.RadiusServer != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_server="+cfg.RadiusServer).Run()
	}
	if cfg.RadiusAcctServer != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_acct_server="+cfg.RadiusAcctServer).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".main.radius_acct_server").Run()
	}
	if cfg.RadiusAuthPort > 0 && cfg.RadiusAuthPort <= 65535 {
		_ = exec.Command("uci", "set", pkg+".main.radius_auth_port="+strconv.Itoa(cfg.RadiusAuthPort)).Run()
	}
	if cfg.RadiusAcctPort > 0 && cfg.RadiusAcctPort <= 65535 {
		_ = exec.Command("uci", "set", pkg+".main.radius_acct_port="+strconv.Itoa(cfg.RadiusAcctPort)).Run()
	}
	if cfg.RadiusCoAListen != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_coa_listen="+cfg.RadiusCoAListen).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".main.radius_coa_listen").Run()
	}
	if cfg.RadiusCoAClients != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_coa_clients="+cfg.RadiusCoAClients).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".main.radius_coa_clients").Run()
	}
	if cfg.RadiusNASID != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_nas_id="+cfg.RadiusNASID).Run()
	}
	if cfg.RadiusNASIP != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_nas_ip="+cfg.RadiusNASIP).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".main.radius_nas_ip").Run()
	}
	if cfg.RadiusSecret != "" {
		_ = exec.Command("uci", "set", pkg+".main.radius_secret="+cfg.RadiusSecret).Run()
	}
	_ = exec.Command("uci", "set", pkg+".main.radius_require_msg_auth="+boolStr(cfg.RadiusRequireMsgAuth)).Run()
	_ = exec.Command("uci", "set", pkg+".main.radius_acct_on_off="+boolStr(cfg.RadiusAcctOnOff)).Run()
	if cfg.DefaultOutgoing != "" {
		_ = exec.Command("uci", "set", pkg+".main.default_outgoing="+cfg.DefaultOutgoing).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".main.default_outgoing").Run()
	}
	_ = exec.Command("uci", "set", pkg+".main.default_kill_switch="+boolStr(cfg.DefaultKillSwitch)).Run()
	_ = exec.Command("uci", "-q", "delete", pkg+".main.iface").Run()
	for _, ifc := range cfg.Ifaces {
		if ifc != "" {
			_ = exec.Command("uci", "add_list", pkg+".main.iface="+ifc).Run()
		}
	}
	return exec.Command("uci", "commit", pkg).Run()
}

// SaveIfaces updates only the `iface` list in UCI.
func SaveIfaces(pkg string, ifaces []string) error {
	if pkg == "" {
		pkg = "netpilot"
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	_ = exec.Command("uci", "set", pkg+".main=netpilot").Run()
	_ = exec.Command("uci", "-q", "delete", pkg+".main.iface").Run()
	for _, ifc := range ifaces {
		if ifc != "" {
			_ = exec.Command("uci", "add_list", pkg+".main.iface="+ifc).Run()
		}
	}
	return exec.Command("uci", "commit", pkg).Run()
}

// SaveGuest persists guest UCI section and commits.
func SaveGuest(pkg string, g db.GuestConfig) error {
	if pkg == "" {
		pkg = "netpilot"
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	_ = exec.Command("uci", "set", pkg+".guest=guest").Run()
	_ = exec.Command("uci", "set", pkg+".guest.enabled="+boolStr(g.Enabled)).Run()
	_ = exec.Command("uci", "set", pkg+".guest.allow_register="+boolStr(g.AllowRegister)).Run()
	_ = exec.Command("uci", "set", pkg+".guest.require_approval="+boolStr(g.RequireApproval)).Run()
	_ = exec.Command("uci", "set", pkg+".guest.download_kbps="+strconv.Itoa(g.DownloadKbps)).Run()
	_ = exec.Command("uci", "set", pkg+".guest.upload_kbps="+strconv.Itoa(g.UploadKbps)).Run()
	_ = exec.Command("uci", "set", pkg+".guest.traffic_limit_mb="+strconv.FormatInt(g.TrafficLimitMB, 10)).Run()
	if g.ExpireType != "" {
		_ = exec.Command("uci", "set", pkg+".guest.expire_type="+g.ExpireType).Run()
	}
	_ = exec.Command("uci", "set", pkg+".guest.expire_value="+strconv.Itoa(g.ExpireValue)).Run()
	if g.OutgoingIface != "" {
		_ = exec.Command("uci", "set", pkg+".guest.outgoing_iface="+g.OutgoingIface).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".guest.outgoing_iface").Run()
	}
	_ = exec.Command("uci", "set", pkg+".guest.kill_switch="+boolStr(g.KillSwitch)).Run()
	return exec.Command("uci", "commit", pkg).Run()
}

// SaveGlobal persists global policy UCI section and commits.
func SaveGlobal(pkg string, g db.GlobalConfig) error {
	if pkg == "" {
		pkg = "netpilot"
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	_ = exec.Command("uci", "set", pkg+".global=global").Run()
	_ = exec.Command("uci", "set", pkg+".global.enabled="+boolStr(g.Enabled)).Run()
	_ = exec.Command("uci", "set", pkg+".global.download_kbps="+strconv.Itoa(g.DownloadKbps)).Run()
	_ = exec.Command("uci", "set", pkg+".global.upload_kbps="+strconv.Itoa(g.UploadKbps)).Run()
	_ = exec.Command("uci", "set", pkg+".global.traffic_limit_mb="+strconv.FormatInt(g.TrafficLimitMB, 10)).Run()
	if g.Period != "" {
		_ = exec.Command("uci", "set", pkg+".global.period="+g.Period).Run()
	}
	if g.OutgoingIface != "" {
		_ = exec.Command("uci", "set", pkg+".global.outgoing_iface="+g.OutgoingIface).Run()
	} else {
		_ = exec.Command("uci", "-q", "delete", pkg+".global.outgoing_iface").Run()
	}
	_ = exec.Command("uci", "set", pkg+".global.kill_switch="+boolStr(g.KillSwitch)).Run()
	return exec.Command("uci", "commit", pkg).Run()
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ExtractPort extracts a TCP port string from a listen address such as ":8085", "0.0.0.0:9090", "[::]:9090", or "9090".
func ExtractPort(addr, fallback string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fallback
	}
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 && n <= 65535 {
			return p
		}
	}
	if n, err := strconv.Atoi(addr); err == nil && n > 0 && n <= 65535 {
		return strconv.Itoa(n)
	}
	return fallback
}

// NormalizeListenAddr validates and normalizes a listen address or bare port number.
func NormalizeListenAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("listen address cannot be empty")
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 1 || n > 65535 {
			return "", fmt.Errorf("invalid port %d (must be 1-65535)", n)
		}
		return ":" + strconv.Itoa(n), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", s, err)
	}
	n, err := strconv.Atoi(portStr)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port %q (must be 1-65535)", portStr)
	}
	if host == "" {
		return ":" + strconv.Itoa(n), nil
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), nil
}

// LoadSystemInfo reads OpenWrt hostname and description from `uci show system`
// (falling back to /etc/config/system and os.Hostname()).
func LoadSystemInfo() SystemInfo {
	var info SystemInfo
	if out, err := exec.Command("uci", "-q", "show", "system").Output(); err == nil && len(out) > 0 {
		info = ParseUCISystemShow(string(out))
	} else if data, err := os.ReadFile("/etc/config/system"); err == nil {
		info = ParseUCISystemFile(string(data))
	}
	if info.Hostname == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			info.Hostname = strings.TrimSpace(h)
		} else {
			info.Hostname = "NetPilot"
		}
	}
	return info
}

// ParseUCISystemShow parses `uci -q show system` output and extracts hostname and description
// from the first `system` section.
func ParseUCISystemShow(text string) SystemInfo {
	var info SystemInfo
	targetSec := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		eq := strings.IndexByte(line, '=')
		if eq < 0 || !strings.HasPrefix(line, "system.") {
			continue
		}
		lhs := strings.TrimPrefix(line[:eq], "system.")
		val := strings.Trim(strings.TrimSpace(line[eq+1:]), "'\"")
		if !strings.Contains(lhs, ".") {
			if targetSec == "" && val == "system" {
				targetSec = lhs
			}
			continue
		}
		parts := strings.SplitN(lhs, ".", 2)
		sec, opt := parts[0], parts[1]
		if targetSec != "" && sec != targetSec {
			continue
		}
		if targetSec == "" && (opt == "hostname" || opt == "description") {
			targetSec = sec
		}
		switch opt {
		case "hostname":
			info.Hostname = val
		case "description":
			info.Description = val
		}
	}
	return info
}

// ParseUCISystemFile parses /etc/config/system directly while preserving spaces inside quoted values.
func ParseUCISystemFile(text string) SystemInfo {
	var info SystemInfo
	inSystem := false
	seenSystem := false
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "config ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "system" && !seenSystem {
				inSystem = true
				seenSystem = true
			} else {
				inSystem = false
			}
			continue
		}
		if !inSystem || !strings.HasPrefix(line, "option ") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "option "))
		sp := strings.IndexAny(rest, " \t")
		if sp < 0 {
			continue
		}
		opt := rest[:sp]
		val := strings.Trim(strings.TrimSpace(rest[sp+1:]), "'\"")
		switch opt {
		case "hostname":
			info.Hostname = val
		case "description":
			info.Description = val
		}
	}
	return info
}

// filterOption114 updates DHCP Option 114 entries while preserving unrelated options
// (including any non-NetPilot Option 114 that does not point at /captive-api).
func filterOption114(tokens []string, portalAPIURL string, enabled bool) ([]string, bool) {
	var kept []string
	hasNetPilot114 := false
	hasExactWant := false
	want := ""
	if enabled && strings.TrimSpace(portalAPIURL) != "" {
		want = "114," + strings.TrimSpace(portalAPIURL)
	}
	for _, tok := range tokens {
		tok = strings.Trim(strings.TrimSpace(tok), "'\"")
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "114,") && strings.Contains(tok, "/captive-api") {
			hasNetPilot114 = true
			if want != "" && tok == want {
				hasExactWant = true
			}
			continue
		}
		kept = append(kept, tok)
	}
	if want != "" {
		kept = append(kept, want)
		if hasExactWant && !hasMultipleMatching(tokens, want) {
			return kept, false
		}
		return kept, true
	}
	return kept, hasNetPilot114
}

func hasMultipleMatching(tokens []string, want string) bool {
	count := 0
	for _, tok := range tokens {
		tok = strings.Trim(strings.TrimSpace(tok), "'\"")
		if strings.HasPrefix(tok, "114,") && strings.Contains(tok, "/captive-api") {
			count++
		}
	}
	return count > 1
}

// SyncDHCPCaptiveOption114 configures or removes RFC 8910 DHCP Option 114 (captive-portal API URL)
// in OpenWrt /etc/config/dhcp (`dhcp.lan.dhcp_option`).
func SyncDHCPCaptiveOption114(portalAPIURL string, enabled bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return SyncDHCPCaptiveOption114Context(ctx, portalAPIURL, enabled)
}

// SyncDHCPCaptiveOption114Context runs DHCP Option 114 synchronization under a shared Context deadline.
func SyncDHCPCaptiveOption114Context(ctx context.Context, portalAPIURL string, enabled bool) error {
	return SyncDHCPCaptiveOption114ContextRequired(ctx, portalAPIURL, enabled, false)
}

const (
	defaultOption114StatePath = "/etc/netpilot/data/dhcp-option114-pending.json"
	option114StateVersion     = 1
)

var (
	opt114Mu        sync.Mutex
	opt114StatePath = defaultOption114StatePath
	dnsmasqInitPath = "/etc/init.d/dnsmasq"
)

// SetOption114StatePath overrides the durable DHCP Option 114 reload-pending marker path.
// Passing an empty string restores the default path.
func SetOption114StatePath(path string) {
	opt114Mu.Lock()
	if strings.TrimSpace(path) == "" {
		opt114StatePath = defaultOption114StatePath
	} else {
		opt114StatePath = path
	}
	opt114Mu.Unlock()
}

func currentOption114StatePath() string {
	opt114Mu.Lock()
	p := opt114StatePath
	opt114Mu.Unlock()
	return p
}

type option114PendingState struct {
	Version       int    `json:"version"`
	ReloadPending bool   `json:"reload_pending"`
	UpdatedAt     string `json:"updated_at"`
}

func loadOption114Pending(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read dhcp option114 state %s: %w", filepath.Base(path), err)
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return false, fmt.Errorf("dhcp option114 state %s is empty", filepath.Base(path))
	}
	var st option114PendingState
	if jErr := json.Unmarshal(b, &st); jErr != nil {
		return false, fmt.Errorf("corrupt dhcp option114 state %s: %w", filepath.Base(path), jErr)
	}
	if st.Version != option114StateVersion {
		return false, fmt.Errorf("unsupported dhcp option114 state version %d", st.Version)
	}
	return st.ReloadPending, nil
}

func saveOption114Pending(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create dhcp option114 state dir: %w", err)
	}
	data, err := json.MarshalIndent(option114PendingState{
		Version:       option114StateVersion,
		ReloadPending: true,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dhcp-opt114-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp dhcp option114 state: %w", err)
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanupTmp = false
	return syncDir(dir)
}

func clearOption114Pending(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("remove dhcp option114 state %s: %w", filepath.Base(path), err)
	}
	return syncDir(filepath.Dir(path))
}

// SyncDHCPCaptiveOption114ContextRequired runs DHCP Option 114 synchronization under ctx.
// When required is true (e.g. during OpenWrt cleanup), missing `uci` is reported as an error
// instead of silently claiming cleanup succeeded. Runtime `dnsmasq reload` completion is tracked
// separately in dhcp-option114-pending.json so a failed or canceled reload is always retried
// even when UCI config already matches (`changed == false`).
func SyncDHCPCaptiveOption114ContextRequired(ctx context.Context, portalAPIURL string, enabled bool, required bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := exec.LookPath("uci"); err != nil {
		if required {
			return fmt.Errorf("uci binary unavailable while DHCP Option 114 cleanup is required: %w", err)
		}
		return nil
	}
	statePath := currentOption114StatePath()
	reloadPending, stateErr := loadOption114Pending(statePath)
	if stateErr != nil {
		return stateErr
	}
	runCmd := func(name string, args ...string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return exec.CommandContext(ctx, name, args...).CombinedOutput()
	}
	out, gErr := runCmd("uci", "-q", "get", "dhcp.lan.dhcp_option")
	if gErr != nil && len(bytes.TrimSpace(out)) == 0 {
		var ee *exec.ExitError
		if !errors.As(gErr, &ee) || ee.ExitCode() != 1 {
			return fmt.Errorf("uci get dhcp.lan.dhcp_option: %w", gErr)
		}
	}
	kept, changed := filterOption114(strings.Fields(strings.TrimSpace(string(out))), portalAPIURL, enabled)
	if !changed && !reloadPending {
		return nil
	}
	var errs []error
	if changed {
		// Persist reload_pending BEFORE committing UCI so a crash, context expiry, or failed
		// reload always causes the next invocation to reconcile dnsmasq runtime state.
		if pErr := saveOption114Pending(statePath); pErr != nil {
			return fmt.Errorf("persist dhcp option114 reload-pending state: %w", pErr)
		}
		if _, dErr := runCmd("uci", "-q", "delete", "dhcp.lan.dhcp_option"); dErr != nil {
			var ee *exec.ExitError
			if !errors.As(dErr, &ee) || ee.ExitCode() != 1 {
				errs = append(errs, fmt.Errorf("uci delete dhcp.lan.dhcp_option: %w", dErr))
			}
		}
		for _, opt := range kept {
			if _, aErr := runCmd("uci", "add_list", "dhcp.lan.dhcp_option="+opt); aErr != nil {
				errs = append(errs, fmt.Errorf("uci add_list dhcp.lan.dhcp_option: %w", aErr))
			}
		}
		if _, cErr := runCmd("uci", "commit", "dhcp"); cErr != nil {
			errs = append(errs, fmt.Errorf("uci commit dhcp: %w", cErr))
		}
	}
	if _, rErr := runCmd(dnsmasqInitPath, "reload"); rErr != nil {
		errs = append(errs, fmt.Errorf("dnsmasq reload: %w", rErr))
	} else if len(errs) == 0 {
		if clErr := clearOption114Pending(statePath); clErr != nil {
			errs = append(errs, clErr)
		}
	}
	return errors.Join(errs...)
}
