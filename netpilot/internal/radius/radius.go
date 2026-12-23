package radius

import (
	"os"
	"os/exec"
	"strings"
)

// DepStatus describes an optional or runtime OpenWrt package probed read-only.
type DepStatus struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Detail    string `json:"detail"`
	Purpose   string `json:"purpose,omitempty"`
	Optional  bool   `json:"optional,omitempty"`
}

// ConflictStatus reports external OpenWrt services that may conflict with NetPilot when active.
type ConflictStatus struct {
	Service string `json:"service"`
	Package string `json:"package"`
	Active  bool   `json:"active"`
	Detail  string `json:"detail,omitempty"`
}

// OpenWrtMajor returns the major OpenWrt version string (e.g. "22", "23", "24", "25") if available.
func OpenWrtMajor() string {
	b, err := os.ReadFile("/etc/openwrt_release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "DISTRIB_RELEASE=") {
			val := strings.Trim(strings.TrimPrefix(line, "DISTRIB_RELEASE="), "'\"")
			if dot := strings.IndexByte(val, '.'); dot > 0 {
				return val[:dot]
			}
			return val
		}
	}
	return ""
}

// PkgManager returns "apk" on OpenWrt 25+ or "opkg" on OpenWrt 22-24.
func PkgManager() string {
	if _, err := exec.LookPath("apk"); err == nil {
		return "apk"
	}
	return "opkg"
}

// CheckConflicts inspects OpenWrt UCI files for active SQM and UPnP services that can conflict with NetPilot.
func CheckConflicts() []ConflictStatus {
	return CheckConflictsFromFiles("/etc/config/sqm", "/etc/config/upnpd")
}

// CheckConflictsFromFiles parses SQM and UPnP UCI configs from explicit paths (test seam).
func CheckConflictsFromFiles(sqmPath, upnpPath string) []ConflictStatus {
	out := []ConflictStatus{}
	if b, err := os.ReadFile(sqmPath); err == nil {
		var activeIfaces []string
		inQueue := false
		secEnabled := false
		secIface := ""
		flushQueue := func() {
			if inQueue && secEnabled {
				if secIface == "" {
					secIface = "unspecified"
				}
				activeIfaces = append(activeIfaces, secIface)
			}
			secEnabled = false
			secIface = ""
		}
		for _, line := range strings.Split(string(b), "\n") {
			tr := strings.TrimSpace(line)
			if tr == "" || strings.HasPrefix(tr, "#") {
				continue
			}
			fields := strings.Fields(tr)
			if len(fields) >= 2 && fields[0] == "config" {
				flushQueue()
				inQueue = fields[1] == "queue"
				continue
			}
			if !inQueue || len(fields) < 3 || fields[0] != "option" {
				continue
			}
			val := strings.Trim(strings.Join(fields[2:], " "), "'\"")
			switch fields[1] {
			case "enabled":
				secEnabled = val == "1"
			case "interface":
				secIface = val
			}
		}
		flushQueue()
		if len(activeIfaces) > 0 {
			out = append(out, ConflictStatus{
				Service: "SQM",
				Package: "luci-app-sqm / sqm-scripts",
				Active:  true,
				Detail:  "enabled on " + strings.Join(activeIfaces, ", "),
			})
		}
	}
	if b, err := os.ReadFile(upnpPath); err == nil {
		inUPnP := false
		enabled := false
		for _, line := range strings.Split(string(b), "\n") {
			tr := strings.TrimSpace(line)
			if tr == "" || strings.HasPrefix(tr, "#") {
				continue
			}
			fields := strings.Fields(tr)
			if len(fields) >= 2 && fields[0] == "config" {
				inUPnP = fields[1] == "upnpd"
				continue
			}
			if inUPnP && len(fields) >= 3 && fields[0] == "option" && fields[1] == "enabled" {
				val := strings.Trim(strings.Join(fields[2:], " "), "'\"")
				enabled = val == "1"
			}
		}
		if enabled {
			out = append(out, ConflictStatus{
				Service: "UPnP",
				Package: "luci-app-upnp / miniupnpd-nftables",
				Active:  true,
				Detail:  "enabled in /etc/config/upnpd",
			})
		}
	}
	return out
}

// CheckDependencies performs read-only host probes for NetPilot Core tools and optional companion packages.
// NetPilot Core does NOT require /etc/freeradius3, SQL drivers, or netpilot-radius-bridge at runtime.
func CheckDependencies() []DepStatus {
	acmePkg := "acme-acmesh"
	major := OpenWrtMajor()
	if major == "22" {
		acmePkg = "acme"
	}
	type depSpec struct {
		name     string
		bin      string
		alts     []string
		purpose  string
		optional bool
	}
	bins := []depSpec{
		{"tc-tiny", "tc", nil, "Bandwidth speed shaping (HTB / ingress police)", false},
		{"nftables/iptables", "nft", nil, "Firewall blocking, portal redirect & quota counters", false},
		{acmePkg, "acme.sh", []string{"/usr/lib/acme/client/acme.sh", "/usr/lib/acme/acme.sh"}, "Automatic HTTPS TLS certificates (ACME)", true},
		{"netpilot-radius-bridge", "netpilot-radius-bridge", nil, "Optional FreeRADIUS admin, SQL schema & sync companion", true},
		{"freeradius3", "radiusd", nil, "Optional local FreeRADIUS daemon (not required for external RADIUS)", true},
		{"freeradius3-mod-files", "", []string{"/etc/freeradius3/mods-enabled/files", "/usr/lib/freeradius3/rlm_files.so"}, "Optional FreeRADIUS files backend (managed by bridge)", true},
		{"freeradius3-mod-pap", "", []string{"/etc/freeradius3/mods-enabled/pap", "/usr/lib/freeradius3/rlm_pap.so"}, "Optional FreeRADIUS PAP module", true},
		{"freeradius3-mod-chap", "", []string{"/etc/freeradius3/mods-enabled/chap", "/usr/lib/freeradius3/rlm_chap.so"}, "Optional FreeRADIUS CHAP module", true},
		{"freeradius3-mod-mschap", "", []string{"/etc/freeradius3/mods-enabled/mschap", "/usr/lib/freeradius3/rlm_mschap.so"}, "Optional FreeRADIUS MS-CHAP module", true},
		{"freeradius3-mod-expiration", "", []string{"/etc/freeradius3/mods-enabled/expiration", "/usr/lib/freeradius3/rlm_expiration.so"}, "Optional FreeRADIUS expiration module", true},
		{"freeradius3-mod-detail", "", []string{"/etc/freeradius3/mods-enabled/detail", "/usr/lib/freeradius3/rlm_detail.so"}, "Optional FreeRADIUS accounting detail log module", true},
		{"freeradius3-utils", "radclient", nil, "Optional CLI tools (NetPilot Core uses pure-Go RADIUS & CoA)", true},
	}
	if major != "22" {
		bins = append(bins, depSpec{"libopenssl-legacy", "", []string{"/usr/lib/ossl-modules/legacy.so"}, "Optional OpenSSL 3 legacy provider for local FreeRADIUS 3", true})
	}
	_, sqlModErr := os.Stat("/usr/lib/freeradius3/rlm_sql.so")
	_, sqlLinkErr := os.Stat("/etc/freeradius3/mods-enabled/sql")
	if sqlModErr == nil || sqlLinkErr == nil {
		bins = append(bins, depSpec{"freeradius3-mod-expr", "", []string{"/etc/freeradius3/mods-enabled/expr", "/usr/lib/freeradius3/rlm_expr.so"}, "Provides %{tolower:...} used by FreeRADIUS SQL queries.conf", true})
	}
	var out []DepStatus
	for _, b := range bins {
		var path string
		err := os.ErrNotExist
		if b.bin != "" {
			path, err = exec.LookPath(b.bin)
		}
		if err != nil {
			for _, alt := range b.alts {
				if _, stErr := os.Stat(alt); stErr == nil {
					path, err = alt, nil
					break
				}
			}
		}
		if err != nil && b.bin == "nft" {
			path, err = exec.LookPath("iptables")
		}
		out = append(out, DepStatus{
			Name:      b.name,
			Installed: err == nil,
			Detail:    path,
			Purpose:   b.purpose,
			Optional:  b.optional,
		})
	}
	return out
}

func sanitizeRadiusSecret(s string) string {
	return strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(s)
}
