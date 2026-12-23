package tc

import (
	"fmt"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

// LocalTrafficPolicy controls how internal LAN traffic, router Samba/NFS services,
// and explicit proxy ports behave during metering and after quota exhaustion.
type LocalTrafficPolicy struct {
	BlockLANAfterQuota   bool
	AllowSambaAfterQuota bool
	AllowNFSAfterQuota   bool
	CountLANTraffic      bool
	LimitLANTraffic      bool
	LocalCIDRs           []string
	ProxyPorts           []string
}

// DefaultLocalTrafficPolicy preserves local LAN, Samba, and NFS access when quota runs out,
// excludes internal LAN traffic from Internet quota metering, and leaves LAN-to-LAN bandwidth unlimited.
func DefaultLocalTrafficPolicy() LocalTrafficPolicy {
	return LocalTrafficPolicy{
		BlockLANAfterQuota:   false,
		AllowSambaAfterQuota: true,
		AllowNFSAfterQuota:   true,
		CountLANTraffic:      false,
		LimitLANTraffic:      false,
	}
}

// ParseCSVTokens splits a comma/space-separated string into trimmed non-empty tokens.
func ParseCSVTokens(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		t := strings.TrimSpace(part)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// ParseValidPorts filters a list of port strings down to valid TCP/UDP ports (1..65535).
func ParseValidPorts(raw string) []string {
	var out []string
	for _, tok := range ParseCSVTokens(raw) {
		if n, err := strconv.Atoi(tok); err == nil && n >= 1 && n <= 65535 {
			out = append(out, strconv.Itoa(n))
		}
	}
	sort.Strings(out)
	return out
}

// DiscoverLocalSubnets collects IPv4 and IPv6 subnets assigned to LAN interfaces plus valid extra CIDRs.
// Note: Passwall FakeIP range (198.18.0.0/15) is intentionally NOT included so it is always metered/blocked as Internet.
func DiscoverLocalSubnets(ifaces []string, extraCIDRs []string) (v4 []string, v6 []string) {
	seen4 := map[string]bool{}
	seen6 := map[string]bool{}
	addNet := func(ipNet *net.IPNet) {
		if ipNet == nil || ipNet.IP == nil {
			return
		}
		if ip4 := ipNet.IP.To4(); ip4 != nil {
			if ip4.IsLoopback() {
				return
			}
			c := (&net.IPNet{IP: ip4.Mask(ipNet.Mask), Mask: ipNet.Mask}).String()
			if !seen4[c] {
				seen4[c] = true
				v4 = append(v4, c)
			}
			return
		}
		ip6 := ipNet.IP.To16()
		if ip6 == nil || ip6.IsLoopback() {
			return
		}
		c := (&net.IPNet{IP: ip6.Mask(ipNet.Mask), Mask: ipNet.Mask}).String()
		if !seen6[c] {
			seen6[c] = true
			v6 = append(v6, c)
		}
	}

	for _, name := range ifaces {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				addNet(ipNet)
			}
		}
	}
	for _, raw := range extraCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(raw); err == nil {
			addNet(ipNet)
		} else if ip := net.ParseIP(raw); ip != nil {
			if ip.To4() != nil {
				addNet(&net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)})
			} else {
				addNet(&net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
			}
		}
	}
	// Always include IPv6 link-local in local_nets6
	if !seen6["fe80::/10"] {
		v6 = append(v6, "fe80::/10")
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// SyncLocalTrafficPolicy synchronizes @local_nets/@local_nets6, the blocked_client subchain
// (Samba, NFS, LAN-to-LAN, explicit proxy ports, Internet/VPN drop), and the top bypass rules
// in accounting_ul / accounting_dl / up_limit without resetting existing per-client byte counters.
func SyncLocalTrafficPolicy(ifaces []string, p LocalTrafficPolicy) {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	v4, v6 := DiscoverLocalSubnets(ifaces, p.LocalCIDRs)
	ports := ParseValidPorts(strings.Join(p.ProxyPorts, ","))
	sig := fmt.Sprintf("bl=%v|sm=%v|nf=%v|cl=%v|ll=%v|v4=%s|v6=%s|pp=%s",
		p.BlockLANAfterQuota, p.AllowSambaAfterQuota, p.AllowNFSAfterQuota, p.CountLANTraffic, p.LimitLANTraffic,
		strings.Join(v4, ","), strings.Join(v6, ","), strings.Join(ports, ","))

	portalSigMu.Lock()
	unchanged := sig == lastLocalSig && nftTableEnsured
	limitLANChanged := limitLANTraffic != p.LimitLANTraffic
	limitLANTraffic = p.LimitLANTraffic
	localSubnetsV4 = append([]string(nil), v4...)
	portalSigMu.Unlock()
	if unchanged {
		return
	}

	ensureNftTable()

	// 1. Update @local_nets and @local_nets6 sets
	for _, spec := range []struct {
		name string
		vals []string
	}{
		{"local_nets", v4},
		{"local_nets6", v6},
	} {
		_ = exec.Command("nft", "flush", "set", "inet", "netpilot", spec.name).Run()
		for _, c := range spec.vals {
			_ = exec.Command("nft", "add", "element", "inet", "netpilot", spec.name, "{", c, "}").Run()
		}
	}

	// 2. Rebuild blocked_client subchain + blocked jump base chain (preserves @blocked_ips & @blocked_macs sets!)
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "blocked_client").Run()
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "blocked_client").Run()

	// Explicit local proxy ports (e.g. Passwall non-transparent SOCKS/HTTP) are always blocked on quota exhaustion
	if len(ports) > 0 {
		for _, proto := range []string{"tcp", "udp"} {
			args := []string{"add", "rule", "inet", "netpilot", "blocked_client", proto, "dport", "{"}
			for i, pt := range ports {
				if i > 0 {
					args = append(args, ",")
				}
				args = append(args, pt)
			}
			args = append(args, "}", "drop", "comment", "np_pol_proxy_"+proto)
			_ = exec.Command("nft", args...).Run()
		}
	}

	// Samba (SMB / NetBIOS: TCP 139,445 / UDP 137,138)
	sambaAct := "drop"
	if p.AllowSambaAfterQuota {
		sambaAct = "return"
	}
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "tcp", "dport", "{", "139", ",", "445", "}", sambaAct, "comment", "np_pol_samba_tcp").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "udp", "dport", "{", "137", ",", "138", "}", sambaAct, "comment", "np_pol_samba_udp").Run()

	// NFS (RPCBind 111, NFS 2049, statd/mountd 32777-32780)
	nfsAct := "drop"
	if p.AllowNFSAfterQuota {
		nfsAct = "return"
	}
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "tcp", "dport", "{", "111", ",", "2049", ",", "32777-32780", "}", nfsAct, "comment", "np_pol_nfs_tcp").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "udp", "dport", "{", "111", ",", "2049", ",", "32777-32780", "}", nfsAct, "comment", "np_pol_nfs_udp").Run()

	// Always keep router DNS, DHCP, portal & LuCI reachable (Samba/NFS already matched above)
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "fib", "daddr", "type", "local", "return", "comment", "np_pol_local").Run()

	// Internal / LAN-to-LAN traffic (mobile <-> laptop, LAN NAS)
	lanAct := "return"
	if p.BlockLANAfterQuota {
		lanAct = "drop"
	}
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "ip", "daddr", "224.0.0.0/4", "return", "comment", "np_pol_mcast").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "ip", "daddr", "255.255.255.255", "return", "comment", "np_pol_bcast").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "ip", "daddr", "@local_nets", lanAct, "comment", "np_pol_lan4").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "ip6", "daddr", "@local_nets6", lanAct, "comment", "np_pol_lan6").Run()

	// Drop all remaining Internet, Passwall FakeIP (198.18.0.0/15), and VPN traffic
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked_client", "drop", "comment", "np_pol_drop_inet").Run()

	// Rebuild base blocked chain with jump rules (IPv4 + IPv6 safe!)
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "blocked").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked", "ether", "saddr", "@blocked_macs", "jump", "blocked_client", "comment", "np_blk_jump_mac").Run()
	_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "blocked", "ip", "saddr", "@blocked_ips", "jump", "blocked_client", "comment", "np_blk_jump_ip").Run()

	// 3. Update top bypass rules in accounting_ul and accounting_dl WITHOUT flushing per-client counters!
	for _, ch := range []struct {
		name      string
		isUpload  bool
		localExpr string
	}{
		{"accounting_ul", true, "daddr"},
		{"accounting_dl", false, "saddr"},
	} {
		_ = deleteRulesContaining(ch.name, `"np_loc_`)
		// Order matters because we use `insert`: insert last-checked rule FIRST so highest-priority rules end up at the top!
		if !p.CountLANTraffic {
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", ch.name, "ip6", ch.localExpr, "@local_nets6", "return", "comment", "np_loc_lan6").Run()
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", ch.name, "ip", ch.localExpr, "@local_nets", "return", "comment", "np_loc_lan4").Run()
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", ch.name, "ip", ch.localExpr, "255.255.255.255", "return", "comment", "np_loc_bcast").Run()
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", ch.name, "ip", ch.localExpr, "224.0.0.0/4", "return", "comment", "np_loc_mcast").Run()
		}
		// Never count router's own local services (Samba/NFS/LuCI/Portal) unless explicit Passwall proxy ports are matched above
		_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", ch.name, "fib", ch.localExpr, "type", "local", "return", "comment", "np_loc_local").Run()
		// Note: counter rules for explicit local proxy ports (if configured) must come ABOVE np_loc_local!
		// They use separate counting per client IP via `ip saddr/daddr <ip>` if needed, so we only ensure
		// transparent Passwall TPROXY/REDIRECT (non-local saddr/daddr + FakeIP 198.18.0.0/15) ALWAYS passes through to counters.
		_ = ch.isUpload
	}

	// 4. Keep tc LAN-to-LAN subnet bypasses and nft fallback rate-limit chains in sync with LimitLANTraffic
	syncAllTCLANSubnetBypass(ifaces)
	if limitLANChanged {
		_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "down_limit").Run()
		_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "up_limit").Run()
		portalSigMu.Lock()
		appliedLimits = map[string]string{}
		portalSigMu.Unlock()
	}

	portalSigMu.Lock()
	lastLocalSig = sig
	portalSigMu.Unlock()
}
