package devices

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"netpilot/internal/db"
)

var (
	dhcpCacheMu      sync.Mutex
	dhcpCacheModTime time.Time
	dhcpCacheSize    int64
	dhcpCacheLeases  []DHCPStaticLease
	dhcpCacheLoaded  bool
)

// ObservedHost represents a live LAN/WLAN client discovered from kernel neighbor cache and DHCP leases.
type ObservedHost struct {
	IP              string
	MAC             string
	Hostname        string
	ClientID        string
	DUID            string
	LeaseTime       string
	IPv6Token       string
	SetTag          string
	MatchTag        string
	Iface           string
	Model           string
	IsRandomizedMAC bool
	IsStaticIP      bool
}

// DHCPStaticLease represents an OpenWrt /etc/config/dhcp `config host` static lease entry.
type DHCPStaticLease struct {
	Section   string   `json:"section"`
	Name      string   `json:"name"`
	MACs      []string `json:"macs"`
	IP        string   `json:"ip"`
	LeaseTime string   `json:"lease_time"`
	DUID      string   `json:"duid"`
	HostID    string   `json:"ipv6_token"`
	Tag       string   `json:"set_tag"`
	MatchTag  string   `json:"match_tag"`
}

// DHCPLease holds a parsed line from dnsmasq /tmp/dhcp.leases.
type DHCPLease struct {
	MAC      string
	IP       string
	Hostname string
	ClientID string
}

var ouiVendors = map[string]string{
	"00:03:93": "Apple", "00:1c:b3": "Apple", "3c:15:c2": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
	"00:16:32": "Samsung", "34:23:ba": "Samsung", "50:cc:f8": "Samsung", "8c:77:12": "Samsung", "cc:07:ab": "Samsung",
	"28:6c:07": "Xiaomi", "64:cc:2e": "Xiaomi", "7c:1d:d9": "Xiaomi", "f8:a4:5f": "Xiaomi",
	"3c:5a:b4": "Google", "54:60:09": "Google", "f4:f5:d8": "Google",
	"00:1b:63": "Intel", "3c:97:0e": "Intel", "7c:7a:91": "Intel", "a4:4c:c8": "Intel", "d8:3b:bf": "Intel",
	"00:e0:4c": "Realtek", "52:54:00": "QEMU VM", "08:00:27": "VirtualBox", "00:0c:29": "VMware",
	"00:e0:fc": "Huawei", "48:46:fb": "Huawei", "b0:5a:da": "HP", "18:d6:c7": "TP-Link", "b0:95:75": "TP-Link",
	"24:0a:c4": "Espressif IoT", "dc:a6:32": "Raspberry Pi", "b8:27:eb": "Raspberry Pi",
}

// loadStaticDHCPCached caches `uci -q show dhcp` keyed by /etc/config/dhcp mtime & size
// so 5s enforcement sweeps avoid spawning `uci` when DHCP static leases have not changed.
func loadStaticDHCPCached() []DHCPStaticLease {
	st, statErr := os.Stat("/etc/config/dhcp")
	if statErr == nil {
		dhcpCacheMu.Lock()
		if dhcpCacheLoaded && st.ModTime().Equal(dhcpCacheModTime) && st.Size() == dhcpCacheSize {
			out := dhcpCacheLeases
			dhcpCacheMu.Unlock()
			return out
		}
		dhcpCacheMu.Unlock()
	}
	staticOut, _ := exec.Command("uci", "-q", "show", "dhcp").Output()
	leases := ParseUCIDHCPHosts(string(staticOut))
	if statErr == nil {
		dhcpCacheMu.Lock()
		dhcpCacheModTime = st.ModTime()
		dhcpCacheSize = st.Size()
		dhcpCacheLeases = leases
		dhcpCacheLoaded = true
		dhcpCacheMu.Unlock()
	}
	return leases
}

func invalidateDHCPCache() {
	dhcpCacheMu.Lock()
	dhcpCacheLoaded = false
	dhcpCacheMu.Unlock()
}

// DiscoverLive queries kernel ARP/neighbor entries, /tmp/dhcp.leases, and cached OpenWrt uci dhcp static leases.
func DiscoverLive(ifaces []string) []ObservedHost {
	neighOut, _ := exec.Command("ip", "neigh", "show").Output()
	leasesBytes, _ := os.ReadFile("/tmp/dhcp.leases")
	leasesByMAC, leasesByIP := ParseDHCPLeases(string(leasesBytes))
	hosts := ParseNeighborTable(string(neighOut), ifaces, LocalIPSet())
	staticLeases := loadStaticDHCPCached()
	return MergeObservedWithStatic(hosts, leasesByMAC, leasesByIP, staticLeases)
}

// LocalIPSet returns all IPv4 addresses assigned to the router itself so router interfaces are never treated as clients.
func LocalIPSet() map[string]bool {
	out := map[string]bool{"127.0.0.1": true}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				out[ipNet.IP.To4().String()] = true
			}
		}
	}
	return out
}

// ParseDHCPLeases parses dnsmasq lease format: `<expiry> <mac> <ip> <hostname> <client_id>`.
func ParseDHCPLeases(text string) (map[string]DHCPLease, map[string]DHCPLease) {
	byMAC := map[string]DHCPLease{}
	byIP := map[string]DHCPLease{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		mac := strings.ToLower(fields[1])
		ip := fields[2]
		hostname := fields[3]
		if hostname == "*" {
			hostname = ""
		}
		cid := ""
		if len(fields) >= 5 && fields[4] != "*" {
			cid = fields[4]
		}
		l := DHCPLease{MAC: mac, IP: ip, Hostname: hostname, ClientID: cid}
		byMAC[mac] = l
		byIP[ip] = l
	}
	return byMAC, byIP
}

// ParseNeighborTable parses `ip neigh show` output and returns reachable/stale IPv4 LAN hosts,
// preferring active states (REACHABLE/DELAY/PROBE) when a MAC recently switched IPs.
func ParseNeighborTable(text string, allowedIfaces []string, localIPs map[string]bool) []ObservedHost {
	allowed := map[string]bool{}
	for _, ifc := range allowedIfaces {
		if ifc != "" {
			allowed[ifc] = true
		}
	}
	type cand struct {
		host ObservedHost
		prio int
	}
	statePrio := func(st string) int {
		switch st {
		case "REACHABLE":
			return 4
		case "DELAY", "PROBE":
			return 3
		case "PERMANENT":
			return 2
		default:
			return 1 // STALE
		}
	}
	bestByMAC := map[string]cand{}
	var macOrder []string
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		ipStr := fields[0]
		parsed := net.ParseIP(ipStr)
		if parsed == nil || parsed.To4() == nil || parsed.IsLoopback() || parsed.IsMulticast() || parsed.IsLinkLocalUnicast() {
			continue
		}
		if localIPs[ipStr] {
			continue
		}
		state := strings.ToUpper(fields[len(fields)-1])
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		var dev, mac string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				dev = fields[i+1]
			case "lladdr":
				mac = strings.ToLower(fields[i+1])
			}
		}
		if dev == "" || mac == "" || (len(allowed) > 0 && !allowed[dev]) {
			continue
		}
		p := statePrio(state)
		if cur, exists := bestByMAC[mac]; !exists {
			macOrder = append(macOrder, mac)
			bestByMAC[mac] = cand{host: ObservedHost{IP: ipStr, MAC: mac, Iface: dev}, prio: p}
		} else if p > cur.prio {
			bestByMAC[mac] = cand{host: ObservedHost{IP: ipStr, MAC: mac, Iface: dev}, prio: p}
		}
	}
	out := make([]ObservedHost, 0, len(macOrder))
	for _, mac := range macOrder {
		out = append(out, bestByMAC[mac].host)
	}
	return out
}

// IsRandomizedMAC reports whether a MAC address has the IEEE 802 locally-administered bit (0x02) set.
func IsRandomizedMAC(mac string) bool {
	parts := strings.Split(strings.TrimSpace(mac), ":")
	if len(parts) != 6 {
		return false
	}
	b, err := strconv.ParseUint(parts[0], 16, 8)
	if err != nil {
		return false
	}
	return (b & 0x02) != 0
}

// DetectModel infers a human-readable device model/vendor from DHCP hostname and OUI prefix.
func DetectModel(mac, hostname string) string {
	lowHost := strings.ToLower(strings.TrimSpace(hostname))
	randMAC := IsRandomizedMAC(mac)
	brand := ""
	switch {
	case strings.Contains(lowHost, "iphone"):
		brand = "Apple iPhone"
	case strings.Contains(lowHost, "ipad"):
		brand = "Apple iPad"
	case strings.Contains(lowHost, "macbook"), strings.Contains(lowHost, "imac"):
		brand = "Apple Mac"
	case strings.Contains(lowHost, "galaxy"), strings.Contains(lowHost, "samsung"):
		brand = "Samsung Galaxy"
	case strings.Contains(lowHost, "pixel"):
		brand = "Google Pixel"
	case strings.Contains(lowHost, "redmi"), strings.Contains(lowHost, "poco"), strings.Contains(lowHost, "xiaomi"):
		brand = "Xiaomi"
	case strings.Contains(lowHost, "huawei"), strings.Contains(lowHost, "honor"):
		brand = "Huawei/Honor"
	case strings.Contains(lowHost, "oneplus"):
		brand = "OnePlus"
	case strings.Contains(lowHost, "desktop-"), strings.Contains(lowHost, "laptop-"), strings.Contains(lowHost, "windows"):
		brand = "Windows PC"
	case strings.Contains(lowHost, "playstation"), strings.Contains(lowHost, "ps4"), strings.Contains(lowHost, "ps5"):
		brand = "PlayStation"
	case strings.Contains(lowHost, "xbox"):
		brand = "Xbox"
	case strings.Contains(lowHost, "android"):
		brand = "Android Device"
	}
	if brand != "" {
		if randMAC {
			return brand + " (Private MAC)"
		}
		return brand
	}
	if len(mac) >= 8 {
		if v, ok := ouiVendors[strings.ToLower(mac[:8])]; ok {
			return v
		}
	}
	if randMAC {
		return "Randomized MAC Device"
	}
	return "Generic Device"
}

// MergeObservedHosts enriches kernel neighbors with DHCP metadata and flags randomized MACs and static IPs.
func MergeObservedHosts(neighbors []ObservedHost, leasesByMAC, leasesByIP map[string]DHCPLease) []ObservedHost {
	return MergeObservedWithStatic(neighbors, leasesByMAC, leasesByIP, nil)
}

// MergeObservedWithStatic enriches neighbors with dynamic dnsmasq leases and OpenWrt UCI DHCP static leases (DUID/IAID, tags, lease time).
func MergeObservedWithStatic(neighbors []ObservedHost, leasesByMAC, leasesByIP map[string]DHCPLease, staticLeases []DHCPStaticLease) []ObservedHost {
	staticByMAC := map[string]DHCPStaticLease{}
	staticByIP := map[string]DHCPStaticLease{}
	staticByDUID := map[string]DHCPStaticLease{}
	for _, sl := range staticLeases {
		for _, m := range sl.MACs {
			staticByMAC[strings.ToLower(m)] = sl
		}
		if sl.IP != "" {
			staticByIP[sl.IP] = sl
		}
		if sl.DUID != "" {
			staticByDUID[NormalizeDUID(sl.DUID)] = sl
		}
	}

	out := make([]ObservedHost, 0, len(neighbors))
	for _, h := range neighbors {
		lease, okMAC := leasesByMAC[strings.ToLower(h.MAC)]
		if okMAC && lease.IP == h.IP {
			h.Hostname = lease.Hostname
			h.ClientID = lease.ClientID
		} else {
			h.IsStaticIP = true
			if lIP, okIP := leasesByIP[h.IP]; okIP && lIP.Hostname != "" {
				h.Hostname = lIP.Hostname
				h.ClientID = lIP.ClientID
			} else if okMAC && lease.Hostname != "" {
				h.Hostname = lease.Hostname
				h.ClientID = lease.ClientID
			}
		}
		if h.DUID == "" && h.ClientID != "" {
			h.DUID = ExtractDUID(h.ClientID)
		}

		// Match OpenWrt DHCP static lease (@host) by MAC, DUID, or IP
		var matchedSL *DHCPStaticLease
		if sl, ok := staticByMAC[strings.ToLower(h.MAC)]; ok {
			matchedSL = &sl
		} else if h.DUID != "" {
			if sl, ok := staticByDUID[NormalizeDUID(h.DUID)]; ok {
				matchedSL = &sl
			}
		} else if sl, ok := staticByIP[h.IP]; ok {
			matchedSL = &sl
		}
		if matchedSL == nil && h.ClientID != "" {
			for i := range staticLeases {
				if DUIDsMatch(staticLeases[i].DUID, h.ClientID) {
					matchedSL = &staticLeases[i]
					break
				}
			}
		}
		if matchedSL != nil {
			h.IsStaticIP = matchedSL.IP != ""
			if h.Hostname == "" && matchedSL.Name != "" {
				h.Hostname = matchedSL.Name
			}
			if matchedSL.DUID != "" {
				h.DUID = matchedSL.DUID
			}
			h.LeaseTime = matchedSL.LeaseTime
			h.IPv6Token = matchedSL.HostID
			h.SetTag = matchedSL.Tag
			h.MatchTag = matchedSL.MatchTag
		}

		h.IsRandomizedMAC = IsRandomizedMAC(h.MAC)
		h.Model = DetectModel(h.MAC, h.Hostname)
		out = append(out, h)
	}
	return out
}

// MatchDevice finds the tracked device/override rule for a live host across randomized MACs, DUID/IAIDs, and static IPs.
// Rules must already be ordered cleanly (e.g., manual/custom/exempt overrides before auto-created entries).
func MatchDevice(obs ObservedHost, rules []db.Device) *db.Device {
	// Pass 1: exact MAC match (for "auto" and "mac" match modes)
	if obs.MAC != "" {
		for i := range rules {
			mode := normalizeMatchMode(rules[i].MatchMode)
			if (mode == "auto" || mode == "mac") && rules[i].MAC != "" && strings.EqualFold(rules[i].MAC, obs.MAC) {
				return &rules[i]
			}
		}
	}
	// Pass 2: OpenWrt DUID / IAID / DHCP ClientID match (survives randomized MACs and dynamic IP changes)
	if obs.DUID != "" || obs.ClientID != "" {
		for i := range rules {
			mode := normalizeMatchMode(rules[i].MatchMode)
			if mode != "auto" && mode != "duid" {
				continue
			}
			if rules[i].DUID != "" && (DUIDsMatch(rules[i].DUID, obs.DUID) || DUIDsMatch(rules[i].DUID, obs.ClientID)) {
				return &rules[i]
			}
			if obs.ClientID != "" && rules[i].ClientID != "" && strings.EqualFold(rules[i].ClientID, obs.ClientID) {
				return &rules[i]
			}
		}
	}
	// Pass 3: exact IP match (catches static IPs and MAC randomization keeping IP)
	if obs.IP != "" {
		for i := range rules {
			mode := normalizeMatchMode(rules[i].MatchMode)
			if (mode == "auto" || mode == "ip") && rules[i].IP != "" && rules[i].IP == obs.IP {
				return &rules[i]
			}
		}
	}
	// Pass 4: exact Hostname match (catches randomized MAC reconnecting with same hostname)
	if obs.Hostname != "" && obs.Hostname != "*" {
		for i := range rules {
			mode := normalizeMatchMode(rules[i].MatchMode)
			if (mode == "auto" || mode == "hostname") && rules[i].Hostname != "" && strings.EqualFold(rules[i].Hostname, obs.Hostname) {
				return &rules[i]
			}
		}
	}
	return nil
}

func normalizeMatchMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "mac", "duid", "ip", "hostname", "auto":
		return strings.ToLower(strings.TrimSpace(m))
	default:
		return "auto"
	}
}

// ParseUCIDHCPHosts parses `uci -q show dhcp` output and returns configured OpenWrt `config host` static leases.
func ParseUCIDHCPHosts(uciOut string) []DHCPStaticLease {
	bySec := map[string]*DHCPStaticLease{}
	var order []string
	getSec := func(sec string) *DHCPStaticLease {
		if l, ok := bySec[sec]; ok {
			return l
		}
		l := &DHCPStaticLease{Section: sec}
		bySec[sec] = l
		order = append(order, sec)
		return l
	}
	for _, line := range strings.Split(uciOut, "\n") {
		line = strings.TrimSpace(line)
		eq := strings.IndexByte(line, '=')
		if eq < 0 || !strings.HasPrefix(line, "dhcp.") {
			continue
		}
		lhs := strings.TrimPrefix(line[:eq], "dhcp.")
		val := strings.Trim(line[eq+1:], "'\"")
		if !strings.Contains(lhs, ".") {
			if val == "host" {
				getSec(lhs)
			}
			continue
		}
		parts := strings.SplitN(lhs, ".", 2)
		sec, opt := parts[0], parts[1]
		l, exists := bySec[sec]
		if !exists {
			continue
		}
		switch opt {
		case "name":
			l.Name = val
		case "mac":
			for _, f := range strings.Fields(line[eq+1:]) {
				m := strings.ToLower(strings.Trim(f, "'\""))
				if m != "" {
					l.MACs = append(l.MACs, m)
				}
			}
		case "ip":
			l.IP = val
		case "leasetime":
			l.LeaseTime = val
		case "duid":
			l.DUID = val
		case "hostid":
			l.HostID = val
		case "tag":
			l.Tag = val
		case "match_tag":
			l.MatchTag = val
		}
	}
	out := make([]DHCPStaticLease, 0, len(order))
	for _, sec := range order {
		out = append(out, *bySec[sec])
	}
	return out
}

// NormalizeDUID canonicalizes a hex DUID/IAID string by stripping delimiters and lowercasing.
func NormalizeDUID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// ExtractDUID extracts a clean DUID from a dnsmasq client-id.
// Handles RFC 4361 client-ids (`ff:<4-byte IAID>:<DUID>`) by stripping the leading 5-byte `ff+IAID` prefix when present.
func ExtractDUID(clientID string) string {
	norm := NormalizeDUID(clientID)
	if len(norm) > 10 && strings.HasPrefix(norm, "ff") {
		return norm[10:]
	}
	return norm
}

// DUIDsMatch returns true when two DUID/ClientID strings represent the same client identity,
// handling OpenWrt DUID hex, colon-separated strings, and RFC 4361 `ff+IAID+DUID` client-ids.
func DUIDsMatch(a, b string) bool {
	na := NormalizeDUID(a)
	nb := NormalizeDUID(b)
	if na == "" || nb == "" {
		return false
	}
	if na == nb {
		return true
	}
	ea := ExtractDUID(a)
	eb := ExtractDUID(b)
	return ea != "" && eb != "" && ea == eb
}

func sanitizeUCIBatchVal(s string) string {
	return strings.NewReplacer("'", "", "\r", "", "\n", "", "\x00", "").Replace(strings.TrimSpace(s))
}

func upsertedDHCPBatch(d *db.Device) string {
	sec := fmt.Sprintf("dhcp.np_dev_%d", d.ID)
	var batch strings.Builder
	batch.WriteString("delete " + sec + "\n")
	batch.WriteString("set " + sec + "=host\n")
	name := strings.TrimSpace(d.Hostname)
	if name == "" {
		name = strings.TrimSpace(d.Name)
	}
	if name != "" {
		batch.WriteString("set " + sec + ".name='" + sanitizeUCIBatchVal(name) + "'\n")
	}
	if d.MAC != "" {
		for _, m := range strings.Fields(strings.ReplaceAll(d.MAC, ",", " ")) {
			if m != "" {
				batch.WriteString("add_list " + sec + ".mac='" + strings.ToLower(sanitizeUCIBatchVal(m)) + "'\n")
			}
		}
	}
	if d.IP != "" {
		batch.WriteString("set " + sec + ".ip='" + sanitizeUCIBatchVal(d.IP) + "'\n")
	}
	if d.DUID != "" {
		batch.WriteString("set " + sec + ".duid='" + NormalizeDUID(d.DUID) + "'\n")
	}
	if d.LeaseTime != "" {
		batch.WriteString("set " + sec + ".leasetime='" + sanitizeUCIBatchVal(d.LeaseTime) + "'\n")
	}
	if d.IPv6Token != "" {
		batch.WriteString("set " + sec + ".hostid='" + sanitizeUCIBatchVal(d.IPv6Token) + "'\n")
	}
	if d.SetTag != "" {
		batch.WriteString("set " + sec + ".tag='" + sanitizeUCIBatchVal(d.SetTag) + "'\n")
	}
	if d.MatchTag != "" {
		batch.WriteString("add_list " + sec + ".match_tag='" + sanitizeUCIBatchVal(d.MatchTag) + "'\n")
	}
	batch.WriteString("commit dhcp\n")
	return batch.String()
}

// UpsertDHCPStaticLease synchronizes a netpilot device rule into OpenWrt's `/etc/config/dhcp`
// (`dhcp.np_dev_<id>=host`) and reloads dnsmasq so static lease + DUID/IAID identification remain native.
func UpsertDHCPStaticLease(d *db.Device) error {
	if d == nil || d.ID <= 0 || !d.SyncDHCP {
		return nil
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	sec := fmt.Sprintf("dhcp.np_dev_%d", d.ID)
	name := strings.TrimSpace(d.Hostname)
	if name == "" {
		name = strings.TrimSpace(d.Name)
	}
	cmd := exec.Command("uci", "-q", "batch")
	cmd.Stdin = strings.NewReader(upsertedDHCPBatch(d))
	if err := cmd.Run(); err != nil {
		// Fallback to individual uci commands if batch fails on an older image.
		_ = exec.Command("uci", "-q", "delete", sec).Run()
		if err := exec.Command("uci", "set", sec+"=host").Run(); err != nil {
			return err
		}
		if name != "" {
			_ = exec.Command("uci", "set", sec+".name="+name).Run()
		}
		if d.MAC != "" {
			for _, m := range strings.Fields(strings.ReplaceAll(d.MAC, ",", " ")) {
				if m != "" {
					_ = exec.Command("uci", "add_list", sec+".mac="+strings.ToLower(m)).Run()
				}
			}
		}
		if d.IP != "" {
			_ = exec.Command("uci", "set", sec+".ip="+d.IP).Run()
		}
		if d.DUID != "" {
			_ = exec.Command("uci", "set", sec+".duid="+NormalizeDUID(d.DUID)).Run()
		}
		if d.LeaseTime != "" {
			_ = exec.Command("uci", "set", sec+".leasetime="+d.LeaseTime).Run()
		}
		if d.IPv6Token != "" {
			_ = exec.Command("uci", "set", sec+".hostid="+d.IPv6Token).Run()
		}
		if d.SetTag != "" {
			_ = exec.Command("uci", "set", sec+".tag="+d.SetTag).Run()
		}
		if d.MatchTag != "" {
			_ = exec.Command("uci", "add_list", sec+".match_tag="+d.MatchTag).Run()
		}
		if err := exec.Command("uci", "commit", "dhcp").Run(); err != nil {
			return err
		}
	}
	invalidateDHCPCache()
	_ = exec.Command("/etc/init.d/dnsmasq", "reload").Run()
	return nil
}

// DeleteDHCPStaticLease removes any `dhcp.np_dev_<id>` static lease created by netpilot.
func DeleteDHCPStaticLease(id int64) error {
	if id <= 0 {
		return nil
	}
	if _, err := exec.LookPath("uci"); err != nil {
		return nil
	}
	sec := fmt.Sprintf("dhcp.np_dev_%d", id)
	if out, err := exec.Command("uci", "-q", "get", sec).Output(); err != nil || strings.TrimSpace(string(out)) == "" {
		return nil
	}
	_ = exec.Command("uci", "-q", "delete", sec).Run()
	if err := exec.Command("uci", "commit", "dhcp").Run(); err != nil {
		return err
	}
	invalidateDHCPCache()
	_ = exec.Command("/etc/init.d/dnsmasq", "reload").Run()
	return nil
}
