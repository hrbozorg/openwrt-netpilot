package pbr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// "NP" prefix in bits 16-31, slot (1..90) in bits 0-7.
	// Bits 8-15 (0x0000ff00) are left untouched so mwan3/mwan3-nft (default mmx_mask 0x3f00) never collides.
	markPrefix       = 0x4e500000
	legacyMarkPrefix = 0x4e500100 // cleaned up on upgrades from older releases
	markMask         = "0xffff0000"
	markMatch        = "0x4e500000"
	preserveMarkMask = "0x0000ff00"
	ipRuleMask       = "0xffff00ff"
	baseTable        = 200
)

// OutgoingIface describes a candidate tunnel or WAN interface for outgoing routing.
type OutgoingIface struct {
	Name   string `json:"name"`
	Device string `json:"device"`
	Kind   string `json:"kind"` // wireguard, openvpn, openconnect, ppp, wan, other
	Up     bool   `json:"up"`
}

// RouteSpec describes the desired outgoing routing policy for one client IP.
type RouteSpec struct {
	OutgoingIface string
	KillSwitch    bool
	MAC           string
}

type appliedRoute struct {
	OutIface   string
	Dev        string
	MAC        string
	KillSwitch bool
	Up         bool
}

var (
	mu            sync.Mutex
	devSlots      = map[string]int{}
	origRPFilter  = map[string]string{}
	appliedRoutes = map[string]appliedRoute{}
	pbrChainsSig  string
	nextSlot      = 1
	pbrHandleRe   = regexp.MustCompile(`# handle (\d+)`)
)

// InvalidateCache clears cached PBR route and chain state while preserving slot assignments
// and saved rp_filter values so the next sync re-verifies kernel/nft state cleanly.
func InvalidateCache() {
	mu.Lock()
	appliedRoutes = map[string]appliedRoute{}
	pbrChainsSig = ""
	mu.Unlock()
}

type uciNetInfo struct {
	Proto  string
	Device string
}

// ListOutgoing returns candidate outgoing interfaces (WireGuard, OpenVPN, OpenConnect, PPP, WAN)
// excluding loopback and configured LAN/WLAN listen interfaces.
func ListOutgoing(excludeLAN []string) []OutgoingIface {
	lanSet := map[string]bool{"lo": true}
	for _, l := range excludeLAN {
		if l != "" {
			lanSet[l] = true
		}
	}

	uciMap := readUCINetwork()
	seen := map[string]OutgoingIface{}

	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifc := range ifaces {
			if lanSet[ifc.Name] {
				continue
			}
			kind := classifyDevice(ifc.Name, uciMap)
			seen[ifc.Name] = OutgoingIface{
				Name:   ifc.Name,
				Device: ifc.Name,
				Kind:   kind,
				Up:     (ifc.Flags & net.FlagUp) != 0,
			}
		}
	}

	// Include UCI-defined VPN/WAN interfaces even if currently down (so kill-switch / pre-config works).
	for uciName, info := range uciMap {
		if lanSet[uciName] || uciName == "loopback" || uciName == "lan" {
			continue
		}
		dev := info.Device
		if dev == "" {
			dev = uciName
		}
		if lanSet[dev] {
			continue
		}
		if cur, ok := seen[dev]; ok {
			if info.Proto != "" && (cur.Kind == "other" || cur.Kind == "wan") {
				cur.Kind = normalizeProto(info.Proto, dev)
				seen[dev] = cur
			}
			continue
		}
		if isSupportedProto(info.Proto) || isTunnelDevice(dev) {
			seen[dev] = OutgoingIface{
				Name:   dev,
				Device: dev,
				Kind:   normalizeProto(info.Proto, dev),
				Up:     isDeviceUp(dev),
			}
		}
	}

	var out []OutgoingIface
	for _, item := range seen {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ApplyClientRoute configures policy-based routing (fwmark + ip rule/route + NAT + MSS + optional kill-switch)
// so traffic from clientIP exits through outIface. Passing empty outIface removes any custom route.
func ApplyClientRoute(clientIP, outIface string, killSwitch bool, lanIfaces []string) error {
	return ApplyClientRouteWithMAC(clientIP, "", outIface, killSwitch, lanIfaces)
}

// ApplyClientRouteWithMAC configures IPv4 PBR and adds an IPv6 kill-switch drop rule when killSwitch
// is enabled and clientMAC is known (prevents IPv6 leaks outside IPv4-only VPN tunnels).
func ApplyClientRouteWithMAC(clientIP, clientMAC, outIface string, killSwitch bool, lanIfaces []string) error {
	if clientIP == "" {
		return nil
	}
	if strings.TrimSpace(outIface) == "" {
		RemoveClientRoute(clientIP)
		return nil
	}
	_ = lockRouteContext(nil)
	defer unlockRoute()
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft not available for outgoing PBR")
	}

	clientMAC = strings.ToLower(strings.TrimSpace(clientMAC))
	dev := ResolveDevice(outIface)
	up := isDeviceUp(dev)
	lanSig := strings.Join(lanIfaces, ",")
	mu.Lock()
	cur, hasCur := appliedRoutes[clientIP]
	sameChains := pbrChainsSig == lanSig
	mu.Unlock()
	if hasCur && sameChains &&
		cur.OutIface == outIface && cur.Dev == dev && cur.MAC == clientMAC &&
		cur.KillSwitch == killSwitch && cur.Up == up {
		return nil
	}

	if err := ensurePBRChains(lanIfaces); err != nil {
		return fmt.Errorf("pbr chain/recovery setup aborted: %w", err)
	}
	slot, err := slotForDevice(dev)
	if err != nil {
		return fmt.Errorf("allocate PBR route table for %s: %w", dev, err)
	}
	tid := baseTable + slot
	fwmark := fmt.Sprintf("0x%08x", markPrefix+slot)
	comment := clientComment(clientIP)
	qComment := quotedComment(comment)
	v6KillComment := comment + "_v6"
	qV6KillComment := quotedComment(v6KillComment)

	if !up && killSwitch {
		if err := persistRouteTableID(tid); err != nil {
			return fmt.Errorf("persist pbr route table %d before kill-switch blackhole: %w", tid, err)
		}
		if out, err := exec.Command("ip", "route", "replace", "blackhole", "default", "table", fmt.Sprintf("%d", tid), "metric", "4096").CombinedOutput(); err != nil {
			log.Printf("netpilot pbr: blackhole route table %d: %v (%s)", tid, err, strings.TrimSpace(string(out)))
		}
		// Add kill-switch drop rule BEFORE removing pbr_mark so packets have zero leak window.
		if !chainHas("pbr_kill", qComment) {
			if out, err := exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_kill",
				"ip", "saddr", clientIP, "fib", "daddr", "type", "!=", "local",
				"drop", "comment", comment).CombinedOutput(); err != nil {
				return fmt.Errorf("nft pbr_kill add (%s): %w (%s)", clientIP, err, strings.TrimSpace(string(out)))
			}
		}
		if clientMAC != "" && !chainHas("pbr_kill", qV6KillComment) {
			_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_kill",
				"ether", "saddr", clientMAC, "meta", "nfproto", "ipv6", "fib", "daddr", "type", "!=", "local",
				"drop", "comment", v6KillComment).Run()
		}
		deleteCommentedRules("pbr_mark", qComment)
		mu.Lock()
		appliedRoutes[clientIP] = appliedRoute{OutIface: outIface, Dev: dev, MAC: clientMAC, KillSwitch: killSwitch, Up: up}
		mu.Unlock()
		return nil
	}
	if !up {
		// Tunnel is down without kill-switch: let system default route handle traffic.
		deleteCommentedRules("pbr_kill", qComment)
		deleteCommentedRules("pbr_kill", qV6KillComment)
		deleteCommentedRules("pbr_mark", qComment)
		mu.Lock()
		appliedRoutes[clientIP] = appliedRoute{OutIface: outIface, Dev: dev, MAC: clientMAC, KillSwitch: killSwitch, Up: up}
		mu.Unlock()
		return nil
	}

	// Allow asymmetric return traffic on VPN/multi-WAN tunnels (saving original value durably before mutating).
	if err := saveOriginalRPFilter(dev); err != nil {
		return fmt.Errorf("persist original rp_filter for %s: %w", dev, err)
	}
	_ = exec.Command("sysctl", "-w", fmt.Sprintf("net.ipv4.conf.%s.rp_filter=2", dev)).Run()

	if err := persistRouteTableID(tid); err != nil {
		return fmt.Errorf("persist pbr route table %d: %w", tid, err)
	}
	if err := syncDeviceRouting(dev, outIface, tid, fwmark, killSwitch); err != nil {
		return err
	}
	ensureDevicePostrouting(dev)

	markChainOut, _ := exec.Command("nft", "list", "chain", "inet", "netpilot", "pbr_mark").Output()
	if !hasClientMarkRule(string(markChainOut), clientIP, fwmark, comment) {
		deleteCommentedRules("pbr_mark", qComment)
		// Preserve bits 8-15 (0x0000ff00) using explicit & / | operators so mwan3 marks survive.
		if out, err := exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_mark",
			"ip", "saddr", clientIP, "meta", "mark", "set", "meta", "mark", "&", preserveMarkMask, "|", fwmark, "comment", comment).CombinedOutput(); err != nil {
			return fmt.Errorf("nft pbr_mark add (%s -> %s): %w (%s)", clientIP, dev, err, strings.TrimSpace(string(out)))
		}
	}
	deleteCommentedRules("pbr_kill", qComment)
	if killSwitch && clientMAC != "" && isTunnelDevice(dev) {
		// Drop IPv6 egress while routing IPv4 over VPN tunnel with kill-switch enabled
		if !chainHas("pbr_kill", qV6KillComment) {
			_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_kill",
				"ether", "saddr", clientMAC, "meta", "nfproto", "ipv6", "fib", "daddr", "type", "!=", "local",
				"drop", "comment", v6KillComment).Run()
		}
	} else {
		deleteCommentedRules("pbr_kill", qV6KillComment)
	}
	mu.Lock()
	appliedRoutes[clientIP] = appliedRoute{OutIface: outIface, Dev: dev, MAC: clientMAC, KillSwitch: killSwitch, Up: up}
	mu.Unlock()
	return nil
}

// RemoveClientRoute deletes any per-IP PBR mark or kill-switch drop rule.
func RemoveClientRoute(clientIP string) {
	if clientIP == "" {
		return
	}
	_ = lockRouteContext(nil)
	defer unlockRoute()
	mu.Lock()
	delete(appliedRoutes, clientIP)
	mu.Unlock()
	qComment := quotedComment(clientComment(clientIP))
	qV6Comment := quotedComment(clientComment(clientIP) + "_v6")
	deleteCommentedRules("pbr_kill", qComment)
	deleteCommentedRules("pbr_kill", qV6Comment)
	deleteCommentedRules("pbr_mark", qComment)
}

// SyncAll refreshes routing tables and kill-switch state across all active client assignments.
func SyncAll(specs map[string]RouteSpec, lanIfaces []string) {
	for ip, spec := range specs {
		if err := ApplyClientRouteWithMAC(ip, spec.MAC, spec.OutgoingIface, spec.KillSwitch, lanIfaces); err != nil {
			log.Printf("netpilot pbr: sync %s -> %s: %v", ip, spec.OutgoingIface, err)
		}
	}
}

// ResolveDevice translates an OpenWrt logical interface name (e.g. "wgvpn", "wan", or "@wan") to its kernel device (e.g. "wg0" or "eth1").
func ResolveDevice(name string) string {
	name = strings.TrimPrefix(strings.TrimSpace(name), "@")
	if name == "" {
		return ""
	}
	if _, err := net.InterfaceByName(name); err == nil {
		return name
	}
	if out, err := exec.Command("ubus", "call", "network.interface."+name, "status").Output(); err == nil {
		var st struct {
			L3Device string `json:"l3_device"`
			Device   string `json:"device"`
		}
		if json.Unmarshal(out, &st) == nil {
			if st.L3Device != "" {
				return st.L3Device
			}
			if st.Device != "" {
				return st.Device
			}
		}
	}
	uciMap := readUCINetwork()
	if info, ok := uciMap[name]; ok && info.Device != "" {
		return info.Device
	}
	return name
}

// slotForDevice allocates or reuses a stable, validated NetPilot PBR slot (table 201..290,
// explicitly skipping Linux reserved tables 253/default, 254/main, 255/local).
// Persisted dev_tables mappings in pbr-recovery.json are restored first so interface-to-table
// ownership remains stable across daemon restarts regardless of client processing order.
// An allocation error is returned if all 87 valid slots are exhausted or persistence fails;
// invalid or unpersisted assignments are never cached in devSlots.
func slotForDevice(dev string) (int, error) {
	dev = strings.TrimSpace(dev)
	if dev == "" {
		return 0, errors.New("empty PBR device name")
	}

	// Restore any durably persisted dev_tables and reserved route_tables first.
	path := currentRecoveryFilePath()
	rec, recExists, recErr := loadRecoveryRecord(path)
	if recErr != nil {
		return 0, recErr
	}

	mu.Lock()
	if recExists {
		for d, tid := range rec.DevTables {
			if _, ok := devSlots[d]; !ok {
				devSlots[d] = tid - baseTable
			}
		}
	}
	if s, ok := devSlots[dev]; ok && isValidNetPilotTableID(baseTable+s) {
		mu.Unlock()
		return s, nil
	}
	used := map[int]bool{}
	for _, s := range devSlots {
		used[s] = true
	}
	if recExists {
		for _, tid := range rec.RouteTables {
			used[tid-baseTable] = true
		}
	}
	start := nextSlot
	if start < 1 || start > 90 {
		start = 1
	}
	chosen := 0
	for offset := 0; offset < 90; offset++ {
		cand := ((start - 1 + offset) % 90) + 1
		if !isValidNetPilotTableID(baseTable + cand) {
			continue // skip Linux reserved tables 253, 254, 255 (slots 53, 54, 55)
		}
		if used[cand] {
			continue
		}
		chosen = cand
		break
	}
	mu.Unlock()

	if chosen == 0 {
		return 0, fmt.Errorf("all NetPilot PBR route table slots (%d-%d excl. 253-255) are exhausted", baseTable+1, baseTable+90)
	}
	// Persist durably BEFORE caching in devSlots so invalid/unpersisted allocations are never cached.
	if err := persistDevTableMapping(dev, baseTable+chosen); err != nil {
		return 0, err
	}
	mu.Lock()
	devSlots[dev] = chosen
	nextSlot = (chosen % 90) + 1
	mu.Unlock()
	return chosen, nil
}

func syncDeviceRouting(dev, origName string, tid int, fwmark string, killSwitch bool) error {
	tStr := fmt.Sprintf("%d", tid)
	if gw := lookupGateway(dev, origName); gw != "" && !isTunnelDevice(dev) {
		if err := exec.Command("ip", "route", "replace", "default", "via", gw, "dev", dev, "table", tStr).Run(); err != nil {
			return fmt.Errorf("ip route via %s dev %s: %w", gw, dev, err)
		}
	} else {
		if err := exec.Command("ip", "route", "replace", "default", "dev", dev, "table", tStr).Run(); err != nil {
			return fmt.Errorf("ip route dev %s: %w", dev, err)
		}
	}
	if killSwitch {
		_ = exec.Command("ip", "route", "replace", "blackhole", "default", "table", tStr, "metric", "4096").Run()
	} else {
		_ = exec.Command("ip", "route", "del", "blackhole", "default", "table", tStr, "metric", "4096").Run()
	}

	slot := tid - baseTable
	fwmarkRule := fwmark + "/" + ipRuleMask
	legacyMark := fmt.Sprintf("0x%08x", legacyMarkPrefix+slot)
	rulesOut, _ := exec.Command("ip", "rule", "show").Output()
	if !hasPolicyRule(string(rulesOut), fwmark, tStr) {
		_ = exec.Command("ip", "rule", "del", "fwmark", fwmarkRule, "table", tStr).Run()
		_ = exec.Command("ip", "rule", "del", "fwmark", fwmark, "table", tStr).Run()
		_ = exec.Command("ip", "rule", "del", "fwmark", legacyMark, "table", tStr).Run()
		if out, err := exec.Command("ip", "rule", "add", "fwmark", fwmarkRule, "table", tStr, "priority", tStr).CombinedOutput(); err != nil {
			return fmt.Errorf("ip rule add (%s -> table %s): %w (%s)", fwmarkRule, tStr, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func lookupGateway(dev, origName string) string {
	// Prefer explicit default route nexthop on dev
	if out, err := exec.Command("ip", "route", "show", "default", "dev", dev).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			for i, f := range fields {
				if f == "via" && i+1 < len(fields) {
					return fields[i+1]
				}
			}
		}
	}
	// Fallback: check any nexthop route on dev
	if out, err := exec.Command("ip", "route", "show", "dev", dev).Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			for i, f := range fields {
				if f == "via" && i+1 < len(fields) {
					return fields[i+1]
				}
			}
		}
	}
	// Check OpenWrt ubus interface route table
	for _, cand := range []string{origName, dev} {
		if cand == "" {
			continue
		}
		if out, err := exec.Command("ubus", "call", "network.interface."+cand, "status").Output(); err == nil {
			var st struct {
				Route []struct {
					Target  string `json:"target"`
					Nexthop string `json:"nexthop"`
				} `json:"route"`
			}
			if json.Unmarshal(out, &st) == nil {
				for _, r := range st.Route {
					if r.Target == "0.0.0.0" && r.Nexthop != "" && r.Nexthop != "0.0.0.0" {
						return r.Nexthop
					}
				}
			}
		}
	}
	return ""
}

func ensurePBRChains(lanIfaces []string) error {
	// Always validate/commit the durable recovery marker BEFORE any early-return cache hit
	// or PBR-owned nftables mutation.
	if err := markRulesActive(); err != nil {
		return fmt.Errorf("persist pbr active state before chain setup: %w", err)
	}
	lanSig := strings.Join(lanIfaces, ",")
	mu.Lock()
	if pbrChainsSig == lanSig {
		mu.Unlock()
		return nil
	}
	mu.Unlock()

	_ = exec.Command("nft", "add", "table", "inet", "netpilot").Run()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "pbr_kill", "{", "type", "filter", "hook", "prerouting", "priority", "-175", ";", "policy", "accept", ";", "}").Run()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "pbr_mark", "{", "type", "filter", "hook", "prerouting", "priority", "-170", ";", "policy", "accept", ";", "}").Run()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "pbr_nat", "{", "type", "nat", "hook", "postrouting", "priority", "srcnat", "-", "1", ";", "policy", "accept", ";", "}").Run()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "pbr_mss", "{", "type", "filter", "hook", "postrouting", "priority", "140", ";", "policy", "accept", ";", "}").Run()

	// Exempt local router, multicast/broadcast & LAN subnets from kill-switch & PBR marking
	// using `insert` so return rules stay above client drop/mark rules even if br-lan gets its IP late.
	cidrs := lanSubnets(lanIfaces)
	for _, chain := range []string{"pbr_kill", "pbr_mark"} {
		out, _ := exec.Command("nft", "list", "chain", "inet", "netpilot", chain).Output()
		existing := string(out)
		if !strings.Contains(existing, `"np_pbr_local"`) {
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", chain, "fib", "daddr", "type", "local", "return", "comment", "np_pbr_local").Run()
		}
		if !strings.Contains(existing, `"np_pbr_mcast"`) {
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", chain, "ip", "daddr", "224.0.0.0/4", "return", "comment", "np_pbr_mcast").Run()
		}
		if !strings.Contains(existing, `"np_pbr_bcast"`) {
			_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", chain, "ip", "daddr", "255.255.255.255", "return", "comment", "np_pbr_bcast").Run()
		}
		for _, cidr := range cidrs {
			cmt := "np_pbr_lan_" + cidr
			if !strings.Contains(existing, quotedComment(cmt)) {
				_ = exec.Command("nft", "insert", "rule", "inet", "netpilot", chain, "ip", "daddr", cidr, "return", "comment", cmt).Run()
			}
		}
	}

	// Ensure fw4 accepts forwarding for NetPilot-marked packets even when tunnel interface is not in wan zone.
	if out, err := exec.Command("nft", "list", "chain", "inet", "fw4", "forward").Output(); err == nil {
		if !strings.Contains(string(out), `"np_pbr_fwd"`) {
			if addOut, err := exec.Command("nft", "insert", "rule", "inet", "fw4", "forward", "meta", "mark", "and", markMask, "==", markMatch, "counter", "accept", "comment", "np_pbr_fwd").CombinedOutput(); err != nil {
				log.Printf("netpilot pbr: fw4 forward rule: %v (%s)", err, strings.TrimSpace(string(addOut)))
			}
		}
	}

	// Ensure Passwall / Passwall2 prerouting hooks skip NetPilot PBR-marked packets
	// so explicit per-user outgoing VPN routes (e.g. OpenVPN-over-Tor tun0) are not hijacked.
	ensurePasswallCoexist()

	mu.Lock()
	pbrChainsSig = lanSig
	mu.Unlock()
	return nil
}

// ensurePasswallCoexist inserts a top return rule for NetPilot PBR fwmark in any Passwall/Passwall2
// prerouting base chains when those tables are active.
func ensurePasswallCoexist() {
	tablesOut, err := exec.Command("nft", "list", "tables").Output()
	if err != nil {
		return
	}
	for _, tbl := range []string{"passwall", "passwall2"} {
		if !strings.Contains(string(tablesOut), "inet "+tbl) {
			continue
		}
		tOut, err := exec.Command("nft", "list", "table", "inet", tbl).Output()
		if err != nil {
			continue
		}
		curChain := ""
		chainHasRule := false
		isPrerouting := false
		flushChain := func() {
			if curChain != "" && isPrerouting && !chainHasRule {
				_ = exec.Command("nft", "insert", "rule", "inet", tbl, curChain,
					"meta", "mark", "and", markMask, "==", markMatch, "return",
					"comment", "np_pbr_bypass_pw").Run()
			}
		}
		for _, line := range strings.Split(string(tOut), "\n") {
			tr := strings.TrimSpace(line)
			if strings.HasPrefix(tr, "chain ") && strings.HasSuffix(tr, "{") {
				flushChain()
				parts := strings.Fields(tr)
				if len(parts) >= 2 {
					curChain = parts[1]
				} else {
					curChain = ""
				}
				chainHasRule = false
				isPrerouting = false
				continue
			}
			if curChain != "" {
				if strings.Contains(tr, "hook prerouting") {
					isPrerouting = true
				}
				if strings.Contains(tr, `"np_pbr_bypass_pw"`) {
					chainHasRule = true
				}
				if tr == "}" {
					flushChain()
					curChain = ""
				}
			}
		}
		flushChain()
	}
}

func clientComment(ip string) string {
	return "np_pbr_" + ip
}

func quotedComment(c string) string {
	return `"` + c + `"`
}

func hasClientMarkRule(chainOut, clientIP, fwmark, comment string) bool {
	qCmt := quotedComment(comment)
	markLower := strings.ToLower(fwmark)
	markVal, err := strconv.ParseUint(strings.TrimPrefix(markLower, "0x"), 16, 64)
	mergedMask := ""
	if err == nil {
		// nftables canonicalizes `meta mark & 0x0000ff00 | 0x4e500001` as `meta mark & 0x4e50ff01 | 0x4e500001`.
		mergedMask = fmt.Sprintf("& 0x%08x", uint64(0x0000ff00)|markVal)
	}
	for _, line := range strings.Split(chainOut, "\n") {
		low := strings.ToLower(line)
		hasMask := strings.Contains(low, "& 0xff00") ||
			strings.Contains(low, "& "+preserveMarkMask) ||
			(mergedMask != "" && strings.Contains(low, mergedMask))
		if strings.Contains(line, qCmt) &&
			strings.Contains(line, "ip saddr "+clientIP+" ") &&
			strings.Contains(low, markLower) &&
			hasMask {
			return true
		}
	}
	return false
}

func hasPolicyRule(rulesOut, fwmark, tableStr string) bool {
	want := strings.ToLower(strings.TrimPrefix(fwmark, "0x") + "/" + ipRuleMask)
	for _, line := range strings.Split(rulesOut, "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, want) && strings.Contains(line, "lookup "+tableStr) {
			return true
		}
	}
	return false
}

func ensureDevicePostrouting(dev string) {
	natCmt := "np_pbr_nat_" + dev
	if !chainHas("pbr_nat", quotedComment(natCmt)) {
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_nat", "oifname", dev, "masquerade", "comment", natCmt).Run()
	}
	mssCmt := "np_pbr_mss_" + dev
	if !chainHas("pbr_mss", quotedComment(mssCmt)) {
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "pbr_mss", "oifname", dev, "tcp", "flags", "syn", "tcp", "option", "maxseg", "size", "set", "rt", "mtu", "comment", mssCmt).Run()
	}
}

func lanSubnets(ifaces []string) []string {
	var cidrs []string
	seen := map[string]bool{}
	for _, name := range ifaces {
		ifc, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() == nil {
				continue
			}
			cidr := (&net.IPNet{IP: ipNet.IP.Mask(ipNet.Mask), Mask: ipNet.Mask}).String()
			if !seen[cidr] {
				seen[cidr] = true
				cidrs = append(cidrs, cidr)
			}
		}
	}
	return cidrs
}

func chainHas(chain, needle string) bool {
	out, err := exec.Command("nft", "list", "chain", "inet", "netpilot", chain).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), needle)
}

func deleteCommentedRules(chain, needle string) {
	deleteCommentedRulesInTable("netpilot", chain, needle)
}

var routeLockSem = make(chan struct{}, 1) // cap-1 semaphore enabling ctx-cancellable lock acquisition

func lockRouteContext(ctx context.Context) error {
	if ctx == nil {
		routeLockSem <- struct{}{}
		return nil
	}
	select {
	case routeLockSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func unlockRoute() {
	<-routeLockSem
}

const defaultCleanupTimeout = 10 * time.Second

func runCleanupCmdCtx(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func isNftTableAbsent(out []byte, err error) bool {
	if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	low := strings.ToLower(string(out))
	return strings.Contains(low, "no such file or directory") || strings.Contains(low, "does not exist")
}

func deleteCommentedRulesInTableCtx(ctx context.Context, table, chain, needle string) []error {
	out, err := runCleanupCmdCtx(ctx, "nft", "-a", "list", "chain", "inet", table, chain)
	if err != nil {
		return []error{fmt.Errorf("nft list chain inet %s %s: %w (%s)", table, chain, err, strings.TrimSpace(string(out)))}
	}
	var errs []error
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, needle) {
			if m := pbrHandleRe.FindStringSubmatch(line); len(m) == 2 {
				if dOut, dErr := runCleanupCmdCtx(ctx, "nft", "delete", "rule", "inet", table, chain, "handle", m[1]); dErr != nil {
					errs = append(errs, fmt.Errorf("nft delete rule inet %s %s handle %s: %w (%s)", table, chain, m[1], dErr, strings.TrimSpace(string(dOut))))
				}
			}
		}
	}
	return errs
}

func deleteCommentedRulesInTable(table, chain, needle string) []error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCleanupTimeout)
	defer cancel()
	return deleteCommentedRulesInTableCtx(ctx, table, chain, needle)
}

type netPilotRule struct {
	Fwmark string
	Table  string
}

var (
	ipRuleMarkRe  = regexp.MustCompile(`fwmark\s+(0x[0-9a-fA-F]+)(?:/(0x[0-9a-fA-F]+))?`)
	ipRuleTableRe = regexp.MustCompile(`lookup\s+(\d+)`)
)

// parseNetPilotRules extracts only `ip rule` entries owned by NetPilot's 0x4e500000/0xffff0000 fwmark range
// (preserving any /mask suffix so CleanupAll deletes both masked and legacy unmasked rules cleanly).
func parseNetPilotRules(rulesOut string) []netPilotRule {
	var out []netPilotRule
	const npMask = uint64(0xffff0000)
	const npMatch = uint64(0x4e500000)
	for _, line := range strings.Split(rulesOut, "\n") {
		mm := ipRuleMarkRe.FindStringSubmatch(line)
		tm := ipRuleTableRe.FindStringSubmatch(line)
		if len(mm) < 2 || len(tm) != 2 {
			continue
		}
		markVal, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(mm[1]), "0x"), 16, 64)
		if err != nil || (markVal&npMask) != npMatch {
			continue
		}
		fw := mm[1]
		if len(mm) >= 3 && mm[2] != "" {
			fw = mm[1] + "/" + mm[2]
		}
		out = append(out, netPilotRule{Fwmark: fw, Table: tm[1]})
	}
	return out
}

func saveOriginalRPFilter(dev string) error {
	mu.Lock()
	_, exists := origRPFilter[dev]
	mu.Unlock()
	if exists {
		return nil
	}
	path := currentRecoveryFilePath()
	rec, recExists, recErr := loadRecoveryRecord(path)
	if recErr != nil {
		return recErr
	}
	if recExists {
		if prev, ok := rec.OrigRPFilter[dev]; ok {
			mu.Lock()
			if _, inMem := origRPFilter[dev]; !inMem {
				origRPFilter[dev] = prev
			}
			mu.Unlock()
			return nil
		}
	}
	out, err := exec.Command("sysctl", "-n", fmt.Sprintf("net.ipv4.conf.%s.rp_filter", dev)).Output()
	if err != nil {
		return fmt.Errorf("read current rp_filter for %s: %w", dev, err)
	}
	val := strings.TrimSpace(string(out))
	if !isValidRPFilterValue(val) {
		return fmt.Errorf("unexpected rp_filter value %q for %s", val, dev)
	}
	return persistRPFilterOriginal(dev, val)
}

func findChainsWithMarker(tableOut, needle string) []string {
	var chains []string
	curChain := ""
	matched := false
	for _, line := range strings.Split(tableOut, "\n") {
		tr := strings.TrimSpace(line)
		if strings.HasPrefix(tr, "chain ") && strings.HasSuffix(tr, "{") {
			if curChain != "" && matched {
				chains = append(chains, curChain)
			}
			parts := strings.Fields(tr)
			if len(parts) >= 2 {
				curChain = parts[1]
			} else {
				curChain = ""
			}
			matched = false
			continue
		}
		if curChain != "" {
			if strings.Contains(tr, needle) {
				matched = true
			}
			if tr == "}" {
				if matched {
					chains = append(chains, curChain)
				}
				curChain = ""
				matched = false
			}
		}
	}
	if curChain != "" && matched {
		chains = append(chains, curChain)
	}
	return chains
}

// CleanupAll removes NetPilot hooks in foreign nftables tables (`fw4`, `passwall`, `passwall2`),
// deletes NetPilot-owned `ip rule` entries and flushes their routing tables, and restores saved `rp_filter` values.
func CleanupAll() error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCleanupTimeout)
	defer cancel()
	return CleanupAllContext(ctx)
}

// CleanupAllContext executes PBR cleanup under one shared Context deadline covering lock
// acquisition and every subprocess. Failed rp_filter restorations remain saved for retry.
// Missing optional passwall/passwall2 tables are ignored; genuine failures (timeouts,
// permission errors, malformed output) and missing required utilities when state exists return errors.
func CleanupAllContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := lockRouteContext(ctx); err != nil {
		return fmt.Errorf("pbr cleanup lock: %w", err)
	}
	defer unlockRoute()

	if err := ctx.Err(); err != nil {
		return err
	}

	var errs []error
	recPath := currentRecoveryFilePath()
	rec, recExists, recErr := loadRecoveryRecord(recPath)
	if recErr != nil {
		// Fail closed: corrupt/unreadable recovery record implies PBR state may exist.
		errs = append(errs, recErr)
	}

	recordedTables := map[int]bool{}
	recordedDevTables := map[string]int{}
	mu.Lock()
	if recExists && recErr == nil {
		for dev, val := range rec.OrigRPFilter {
			if _, ok := origRPFilter[dev]; !ok {
				origRPFilter[dev] = val
			}
		}
		for _, tid := range rec.RouteTables {
			recordedTables[tid] = true
		}
		for dev, tid := range rec.DevTables {
			recordedDevTables[dev] = tid
			recordedTables[tid] = true
		}
	}
	hasActiveRoutes := (recExists && rec.RulesActive) || recErr != nil || len(recordedTables) > 0 || len(origRPFilter) > 0 || len(appliedRoutes) > 0 || pbrChainsSig != ""
	saved := make(map[string]string, len(origRPFilter))
	for dev, val := range origRPFilter {
		saved[dev] = val
	}
	mu.Unlock()

	if _, err := exec.LookPath("nft"); err != nil {
		if hasActiveRoutes {
			errs = append(errs, fmt.Errorf("nft binary unavailable while PBR hooks may remain: %w", err))
		}
	} else {
		errs = append(errs, deleteCommentedRulesInTableCtx(ctx, "fw4", "forward", `"np_pbr_fwd"`)...)
		for _, tbl := range []string{"passwall", "passwall2"} {
			if err := ctx.Err(); err != nil {
				errs = append(errs, fmt.Errorf("pbr cleanup canceled before %s check: %w", tbl, err))
				break
			}
			tOut, err := runCleanupCmdCtx(ctx, "nft", "list", "table", "inet", tbl)
			if err != nil {
				if isNftTableAbsent(tOut, err) {
					continue // expected absent optional table
				}
				errs = append(errs, fmt.Errorf("nft list table inet %s: %w (%s)", tbl, err, strings.TrimSpace(string(tOut))))
				continue
			}
			for _, ch := range findChainsWithMarker(string(tOut), `"np_pbr_bypass_pw"`) {
				errs = append(errs, deleteCommentedRulesInTableCtx(ctx, tbl, ch, `"np_pbr_bypass_pw"`)...)
			}
		}
	}

	tablesToFlush := make(map[int]bool, len(recordedTables))
	for tid := range recordedTables {
		tablesToFlush[tid] = true
	}
	flushedOK := map[int]bool{}
	if _, err := exec.LookPath("ip"); err != nil {
		if hasActiveRoutes {
			errs = append(errs, fmt.Errorf("ip binary unavailable while PBR rules/tables may remain: %w", err))
		}
	} else if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("pbr cleanup canceled before ip rule check: %w", err))
	} else {
		if rulesOut, err := runCleanupCmdCtx(ctx, "ip", "rule", "show"); err != nil {
			errs = append(errs, fmt.Errorf("ip rule show: %w (%s)", err, strings.TrimSpace(string(rulesOut))))
		} else {
			for _, r := range parseNetPilotRules(string(rulesOut)) {
				tid, validTID := parseNetPilotTableID(r.Table)
				if validTID {
					tablesToFlush[tid] = true
				}
				if dOut, dErr := runCleanupCmdCtx(ctx, "ip", "rule", "del", "fwmark", r.Fwmark, "table", r.Table); dErr != nil {
					errs = append(errs, fmt.Errorf("ip rule del fwmark %s table %s: %w (%s)", r.Fwmark, r.Table, dErr, strings.TrimSpace(string(dOut))))
				}
				if validTID && !flushedOK[tid] {
					if fOut, fErr := runCleanupCmdCtx(ctx, "ip", "route", "flush", "table", strconv.Itoa(tid)); fErr != nil {
						errs = append(errs, fmt.Errorf("ip route flush table %d: %w (%s)", tid, fErr, strings.TrimSpace(string(fOut))))
					} else {
						flushedOK[tid] = true
					}
				}
			}
		}
		// Retry every durably recorded NetPilot table independently even when its policy rule
		// no longer appears in `ip rule show` (e.g. previous run deleted rule then flush failed).
		pendingTIDs := make([]int, 0, len(tablesToFlush))
		for tid := range tablesToFlush {
			if !flushedOK[tid] {
				pendingTIDs = append(pendingTIDs, tid)
			}
		}
		sort.Ints(pendingTIDs)
		for _, tid := range pendingTIDs {
			if err := ctx.Err(); err != nil {
				errs = append(errs, fmt.Errorf("pbr cleanup canceled before route flush table %d: %w", tid, err))
				break
			}
			if fOut, fErr := runCleanupCmdCtx(ctx, "ip", "route", "flush", "table", strconv.Itoa(tid)); fErr != nil {
				errs = append(errs, fmt.Errorf("ip route flush table %d: %w (%s)", tid, fErr, strings.TrimSpace(string(fOut))))
			} else {
				flushedOK[tid] = true
			}
		}
	}
	var remainingTables []int
	remainingSet := map[int]bool{}
	for tid := range tablesToFlush {
		if !flushedOK[tid] {
			remainingTables = append(remainingTables, tid)
			remainingSet[tid] = true
		}
	}
	sort.Ints(remainingTables)
	remainingDevTables := map[string]int{}
	for dev, tid := range recordedDevTables {
		if remainingSet[tid] {
			remainingDevTables[dev] = tid
		}
	}

	restoredDevs := make([]string, 0, len(saved))
	if len(saved) > 0 {
		if _, err := exec.LookPath("sysctl"); err != nil {
			errs = append(errs, fmt.Errorf("sysctl binary unavailable while %d rp_filter value(s) await restore: %w", len(saved), err))
		} else {
			for dev, val := range saved {
				if err := ctx.Err(); err != nil {
					errs = append(errs, fmt.Errorf("sysctl restore rp_filter %s canceled: %w", dev, err))
					continue
				}
				if sOut, sErr := runCleanupCmdCtx(ctx, "sysctl", "-w", fmt.Sprintf("net.ipv4.conf.%s.rp_filter=%s", dev, val)); sErr != nil {
					errs = append(errs, fmt.Errorf("sysctl restore rp_filter %s: %w (%s)", dev, sErr, strings.TrimSpace(string(sOut))))
					continue
				}
				restoredDevs = append(restoredDevs, dev)
			}
		}
	}

	mu.Lock()
	// Remove ONLY successfully restored rp_filter entries so failed restorations remain retryable.
	for _, dev := range restoredDevs {
		delete(origRPFilter, dev)
	}
	remainingRP := make(map[string]string, len(origRPFilter))
	for dev, val := range origRPFilter {
		remainingRP[dev] = val
	}
	if len(errs) == 0 {
		devSlots = map[string]int{}
		appliedRoutes = map[string]appliedRoute{}
		pbrChainsSig = ""
		nextSlot = 1
	}
	mu.Unlock()

	// Persist durable recovery record state ONLY if it was not already corrupt (never overwrite corrupt evidence).
	if recErr == nil {
		if len(errs) == 0 && len(remainingRP) == 0 && len(remainingTables) == 0 && len(remainingDevTables) == 0 {
			if recExists {
				if rErr := removeRecoveryRecord(recPath); rErr != nil {
					errs = append(errs, rErr)
				}
			}
		} else if recExists || len(remainingRP) > 0 || len(remainingTables) > 0 || len(remainingDevTables) > 0 || hasActiveRoutes {
			updated := recoveryRecord{
				Version:      recoveryRecordVersion,
				RulesActive:  hasActiveRoutes && len(errs) > 0,
				DevTables:    remainingDevTables,
				RouteTables:  remainingTables,
				OrigRPFilter: remainingRP,
			}
			if sErr := saveRecoveryRecord(recPath, updated); sErr != nil {
				errs = append(errs, fmt.Errorf("persist remaining pbr recovery record: %w", sErr))
			}
		}
	}

	return errors.Join(errs...)
}

func isDeviceUp(dev string) bool {
	ifc, err := net.InterfaceByName(dev)
	return err == nil && (ifc.Flags&net.FlagUp) != 0
}

func isTunnelDevice(dev string) bool {
	return strings.HasPrefix(dev, "wg") ||
		strings.HasPrefix(dev, "tun") ||
		strings.HasPrefix(dev, "tap") ||
		strings.HasPrefix(dev, "vpn-") ||
		strings.HasPrefix(dev, "oc") ||
		strings.HasPrefix(dev, "ppp")
}

func classifyDevice(dev string, uciMap map[string]uciNetInfo) string {
	switch {
	case strings.HasPrefix(dev, "wg"):
		return "wireguard"
	case strings.HasPrefix(dev, "tun"), strings.HasPrefix(dev, "tap"):
		return "openvpn"
	case strings.HasPrefix(dev, "vpn-"), strings.HasPrefix(dev, "oc"):
		return "openconnect"
	case strings.HasPrefix(dev, "ppp"):
		return "ppp"
	}
	for name, info := range uciMap {
		if info.Device == dev || name == dev {
			if info.Proto != "" {
				return normalizeProto(info.Proto, dev)
			}
		}
	}
	if strings.HasPrefix(dev, "eth") || strings.HasPrefix(dev, "wan") || strings.HasPrefix(dev, "wwan") || strings.HasPrefix(dev, "usb") {
		return "wan"
	}
	return "other"
}

func normalizeProto(proto, dev string) string {
	switch strings.ToLower(proto) {
	case "wireguard":
		return "wireguard"
	case "openconnect":
		return "openconnect"
	case "openvpn":
		return "openvpn"
	case "pppoe", "ppp", "pptp", "l2tp":
		return "ppp"
	case "dhcp", "static", "wwan", "qmi", "ncm", "mbim":
		return "wan"
	default:
		return classifyDevice(dev, nil)
	}
}

func isSupportedProto(proto string) bool {
	switch strings.ToLower(proto) {
	case "wireguard", "openconnect", "openvpn", "pppoe", "ppp", "pptp", "l2tp", "dhcp", "wwan", "qmi", "ncm", "mbim":
		return true
	}
	return false
}

func readUCINetwork() map[string]uciNetInfo {
	res := map[string]uciNetInfo{}
	out, err := exec.Command("uci", "-q", "show", "network").Output()
	if err != nil {
		return res
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		eq := strings.IndexByte(line, '=')
		if eq < 0 || !strings.HasPrefix(line, "network.") {
			continue
		}
		lhs := strings.TrimPrefix(line[:eq], "network.")
		val := strings.Trim(line[eq+1:], "'\"")
		parts := strings.SplitN(lhs, ".", 2)
		if len(parts) != 2 {
			continue
		}
		sec, opt := parts[0], parts[1]
		if strings.HasPrefix(sec, "@") {
			continue
		}
		info := res[sec]
		switch opt {
		case "proto":
			info.Proto = val
		case "device", "ifname":
			info.Device = val
		}
		res[sec] = info
	}
	return res
}
