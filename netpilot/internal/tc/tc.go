package tc

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	portalSigMu     sync.Mutex
	lastPortalSig   string
	lastWGSig       string
	lastLocalSig    string
	nftTableEnsured bool
	limitLANTraffic bool
	localSubnetsV4  []string
	appliedLimits   = map[string]string{}
	allowedCache    = map[string]string{}
	blockedCache    = map[string]string{}

	nftHandleRe = regexp.MustCompile(`# handle (\d+)`)
	tcPrefRe    = regexp.MustCompile(`\b(?:pref|prio)\s+(\d+)\b`)
	tcClassRe   = regexp.MustCompile(`\bclass\s+htb\s+(1:[0-9a-fA-F]+)\b`)
	acctDLRe    = regexp.MustCompile(`packets \d+ bytes (\d+) comment "np_dl_([^"]+)"`)
	acctULRe    = regexp.MustCompile(`packets \d+ bytes (\d+) comment "np_ul_([^"]+)"`)
)

const (
	tcServiceBypassMinPrio = 10
	tcServiceBypassMaxPrio = 19
	tcLANBypassMinPrio     = 20
	tcLANBypassMaxPrio     = 49
	tcBypassFallbackMin    = 50
	tcBypassFallbackMax    = 99
)

var (
	tcIPFilterMinPrio = 100
	tcIPFilterMaxPrio = 65534
)

// InvalidateCache clears in-memory table, policy, allow/block, and shaping caches
// so the next enforcement tick re-verifies and reapplies rules cleanly.
func InvalidateCache() {
	portalSigMu.Lock()
	nftTableEnsured = false
	lastPortalSig = ""
	lastWGSig = ""
	lastLocalSig = ""
	appliedLimits = map[string]string{}
	allowedCache = map[string]string{}
	blockedCache = map[string]string{}
	portalSigMu.Unlock()
}

// VerifyTableAlive checks whether `inet netpilot` still exists (e.g. after an external
// `nft flush ruleset` or firewall reload) and invalidates all caches if missing.
func VerifyTableAlive() bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	if err := exec.Command("nft", "list", "table", "inet", "netpilot").Run(); err != nil {
		InvalidateCache()
		return false
	}
	return true
}

func limitCacheKey(iface, ip string) string {
	return iface + "|" + ip
}

// ApplyLimit configures bidirectional speed limits for a client IP on the given interface.
// Download (router -> client) uses tc HTB + u32 with an nftables `down_limit` fallback when tc is missing or fails.
// Upload (client -> router/WAN) uses tc ingress police with an nftables `up_limit` fallback.
// Unchanged limits already applied since the last invalidation are skipped without spawning subprocesses.
func ApplyLimit(iface, ip string, downKbps, upKbps int) error {
	if ip == "" {
		return nil
	}
	sig := fmt.Sprintf("%d:%d", downKbps, upKbps)
	key := limitCacheKey(iface, ip)
	portalSigMu.Lock()
	if cur, ok := appliedLimits[key]; ok && cur == sig {
		portalSigMu.Unlock()
		return nil
	}
	portalSigMu.Unlock()

	tcBin, _ := exec.LookPath("tc")
	var errs []string

	// Download shaping (egress on LAN/WLAN bridge toward client, or nft postrouting fallback)
	if downKbps > 0 {
		tcDownOK := false
		if iface != "" && tcBin != "" {
			if err := applyTCDownloadLimit(tcBin, iface, ip, downKbps); err == nil {
				tcDownOK = true
			}
		}
		if tcDownOK {
			_ = deleteRulesByIP("down_limit", ip)
		} else if err := applyNftDownloadLimit(ip, downKbps); err != nil {
			errs = append(errs, fmt.Sprintf("download limit: %v", err))
		}
	} else {
		if iface != "" && tcBin != "" {
			removeTCDownloadLimit(tcBin, iface, ip)
		}
		_ = deleteRulesByIP("down_limit", ip)
	}

	// Upload shaping (ingress police on LAN/WLAN bridge, or nft prerouting fallback)
	if upKbps > 0 {
		tcUpOK := false
		if iface != "" && tcBin != "" {
			if err := applyTCUploadLimit(tcBin, iface, ip, upKbps); err == nil {
				tcUpOK = true
			}
		}
		if tcUpOK {
			_ = deleteRulesByIP("up_limit", ip)
		} else if err := applyNftUploadLimit(ip, upKbps); err != nil {
			errs = append(errs, fmt.Sprintf("upload limit: %v", err))
		}
	} else {
		if iface != "" && tcBin != "" {
			removeTCUploadLimit(tcBin, iface, ip)
		}
		_ = deleteRulesByIP("up_limit", ip)
	}

	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	portalSigMu.Lock()
	appliedLimits[key] = sig
	portalSigMu.Unlock()
	return nil
}

// inspectRootQdisc checks `tc qdisc show dev <iface>` for a non-default root qdisc.
// Returns (present, isNPHandle1HTB):
//   - empty output or kernel-default leaf qdiscs (`noqueue`, `pfifo_fast`, handle `0:`) -> (false, false)
//   - `qdisc htb 1: root` -> (true, true) (reusable ONLY if durably recorded RootOwned)
//   - any other explicit root qdisc -> (true, false) (foreign; NEVER touch or adopt)
func inspectRootQdisc(qdiscShowOut string) (bool, bool) {
	for _, raw := range strings.Split(qdiscShowOut, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "qdisc ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		kind, handle := fields[1], fields[2]
		isRoot := false
		for _, f := range fields[3:] {
			if f == "root" {
				isRoot = true
				break
			}
		}
		if !isRoot {
			continue
		}
		if handle == "0:" && (kind == "noqueue" || kind == "pfifo_fast" || kind == "fq_codel" || kind == "mq" || kind == "fq") {
			continue
		}
		if kind == "htb" && handle == "1:" {
			return true, true
		}
		return true, false
	}
	return false, false
}

// inspectIngressQdisc reports whether `tc qdisc show dev <iface>` shows an ingress qdisc.
func inspectIngressQdisc(qdiscShowOut string) bool {
	for _, raw := range strings.Split(qdiscShowOut, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "qdisc ingress ") {
			return true
		}
	}
	return false
}

func isTCAbsentErr(out []byte, err error) bool {
	if err == nil {
		return true
	}
	low := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(low, "no such file") ||
		strings.Contains(low, "cannot find") ||
		strings.Contains(low, "does not exist") ||
		strings.Contains(low, "no such device") ||
		strings.Contains(low, "answer is invalid")
}

func hasAnyNonEmptyLine(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) != "" {
			return true
		}
	}
	return false
}

// extractAllFilterPrios parses all occupied filter priorities from `tc filter show`.
func extractAllFilterPrios(filterShowOut string) map[int]bool {
	out := map[int]bool{}
	for _, m := range tcPrefRe.FindAllStringSubmatch(filterShowOut, -1) {
		if len(m) != 2 {
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 65535 {
			out[n] = true
		}
	}
	return out
}

// extractAllClassIDs parses all occupied HTB 1:xxx class IDs (lowercased) from `tc class show`.
func extractAllClassIDs(classShowOut string) map[string]bool {
	out := map[string]bool{}
	for _, m := range tcClassRe.FindAllStringSubmatch(classShowOut, -1) {
		if len(m) == 2 {
			out[strings.ToLower(m[1])] = true
		}
	}
	return out
}

// allocateSafePrio selects a priority in [minPrio, maxPrio] (falling back to optional
// fallback [fbMin, fbMax] when fbMax >= fbMin) that is not occupied by any foreign filter
// and not already owned by another NetPilot artifact.
func allocateSafePrio(occupied, owned map[int]bool, preferred, minPrio, maxPrio, fbMin, fbMax int) (int, error) {
	isFree := func(p int) bool {
		return p > 0 && p <= 65535 && !occupied[p] && !owned[p]
	}
	if preferred >= minPrio && preferred <= maxPrio && isFree(preferred) {
		return preferred, nil
	}
	for p := minPrio; p <= maxPrio; p++ {
		if isFree(p) {
			return p, nil
		}
	}
	if fbMax >= fbMin && fbMin > 0 {
		for p := fbMin; p <= fbMax; p++ {
			if isFree(p) {
				return p, nil
			}
		}
	}
	return 0, fmt.Errorf("no free TC filter priority available in range %d-%d", minPrio, maxPrio)
}

// allocateSafeClassID selects an HTB 1:xxx class ID that is not occupied by any foreign
// class and not already owned by another NetPilot IP.
func allocateSafeClassID(occupied, owned map[string]bool, preferred int) (string, error) {
	cand := strings.ToLower(fmt.Sprintf("1:%x", preferred))
	if preferred >= 2 && preferred < 0xffff && preferred != 0x999 && !occupied[cand] && !owned[cand] {
		return cand, nil
	}
	for id := 2; id < 0xffff; id++ {
		if id == 0x999 {
			continue
		}
		c := fmt.Sprintf("1:%x", id)
		if !occupied[c] && !owned[c] {
			return c, nil
		}
	}
	return "", errors.New("no free TC HTB class ID available under root 1:")
}

func applyTCDownloadLimit(tcBin, iface, ip string, downKbps int) error {
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return fmt.Errorf("load tc ownership (%s): %w", iface, err)
	}
	qOut, qErr := exec.Command(tcBin, "qdisc", "show", "dev", iface).CombinedOutput()
	if qErr != nil {
		return fmt.Errorf("tc qdisc show dev %s: %w (%s)", iface, qErr, strings.TrimSpace(string(qOut)))
	}
	present, isHTB1 := inspectRootQdisc(string(qOut))
	if present && (!isHTB1 || !ent.RootOwned) {
		return fmt.Errorf("refusing to modify foreign root qdisc on %s", iface)
	}
	if !present {
		if out, err := exec.Command(tcBin, "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "999").CombinedOutput(); err != nil {
			return fmt.Errorf("tc qdisc add root htb dev %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
		}
		if err := recordOwnedRoot(iface); err != nil {
			return fmt.Errorf("persist tc root ownership (%s): %w", iface, err)
		}
		ent.RootOwned = true
	}

	cOut, cErr := exec.Command(tcBin, "class", "show", "dev", iface).CombinedOutput()
	if cErr != nil {
		return fmt.Errorf("tc class show dev %s: %w (%s)", iface, cErr, strings.TrimSpace(string(cOut)))
	}
	fOut, fErr := exec.Command(tcBin, "filter", "show", "dev", iface, "parent", "1:").CombinedOutput()
	if fErr != nil {
		return fmt.Errorf("tc filter show dev %s parent 1:: %w (%s)", iface, fErr, strings.TrimSpace(string(fOut)))
	}
	occupiedClasses := extractAllClassIDs(string(cOut))
	occupiedPrios := extractAllFilterPrios(string(fOut))

	// Default class 1:999 collision check: NEVER overwrite a foreign 1:999 class.
	if occupiedClasses["1:999"] && strings.ToLower(ent.DefaultRootClass) != "1:999" {
		return fmt.Errorf("refusing to overwrite foreign HTB class 1:999 on %s", iface)
	}
	if ent.DefaultRootClass == "" {
		if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
			e.DefaultRootClass = "1:999"
			e.RootClasses = mergeStrings(e.RootClasses, []string{"1:999"})
		}); err != nil {
			return fmt.Errorf("persist tc default class ownership (%s): %w", iface, err)
		}
		ent.DefaultRootClass = "1:999"
	}
	if out, err := exec.Command(tcBin, "class", "replace", "dev", iface, "parent", "1:", "classid", "1:999",
		"htb", "rate", "1000mbit", "ceil", "1000mbit").CombinedOutput(); err != nil {
		return fmt.Errorf("tc class replace default 1:999: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	occupiedClasses["1:999"] = true

	if _, bErr := ensureTCLocalBypass(iface); bErr != nil {
		return fmt.Errorf("ensure tc local bypass (%s): %w", iface, bErr)
	}

	// Reload ownership entry after bypass filters may have claimed priorities.
	ent, err = loadOwnedEntry(iface)
	if err != nil {
		return fmt.Errorf("reload tc ownership (%s): %w", iface, err)
	}
	ownedClasses := ent.ownedRootClassSet()
	ownedPrios := ent.ownedRootPrioSet()

	classHex := strings.ToLower(ent.IPRootClass[ip])
	if classHex == "" {
		classHex, err = allocateSafeClassID(occupiedClasses, ownedClasses, ipToClassID(ip))
		if err != nil {
			return fmt.Errorf("allocate tc root class (%s, %s): %w", iface, ip, err)
		}
	}
	prio := ent.IPRootFilter[ip]
	if prio == 0 {
		// Refresh filter list after bypass updates so newly created bypass prios are seen.
		if rfOut, rfErr := exec.Command(tcBin, "filter", "show", "dev", iface, "parent", "1:").CombinedOutput(); rfErr == nil {
			occupiedPrios = extractAllFilterPrios(string(rfOut))
		}
		preferred := tcIPFilterMinPrio + ipToClassID(ip)
		if preferred > tcIPFilterMaxPrio {
			preferred = tcIPFilterMinPrio
		}
		prio, err = allocateSafePrio(occupiedPrios, ownedPrios, preferred, tcIPFilterMinPrio, tcIPFilterMaxPrio, 0, -1)
		if err != nil {
			return fmt.Errorf("allocate tc root filter priority (%s, %s): %w", iface, ip, err)
		}
	}

	// Persist selected class ID and filter priority BEFORE applying kernel mutations.
	if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
		if e.IPRootClass == nil {
			e.IPRootClass = map[string]string{}
		}
		if e.IPRootFilter == nil {
			e.IPRootFilter = map[string]int{}
		}
		e.IPRootClass[ip] = classHex
		e.IPRootFilter[ip] = prio
		e.RootClasses = mergeStrings(e.RootClasses, []string{"1:999", classHex})
		e.RootFilters = mergeInts(e.RootFilters, []int{prio})
	}); err != nil {
		return fmt.Errorf("persist tc root artifacts (%s): %w", iface, err)
	}

	if out, err := exec.Command(tcBin, "class", "replace", "dev", iface, "parent", "1:", "classid", classHex,
		"htb", "rate", fmt.Sprintf("%dkbit", downKbps), "ceil", fmt.Sprintf("%dkbit", downKbps)).CombinedOutput(); err != nil {
		return fmt.Errorf("tc class replace: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(tcBin, "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", fmt.Sprintf("%d", prio),
		"u32", "match", "ip", "dst", ip+"/32", "flowid", classHex).CombinedOutput(); err != nil {
		return fmt.Errorf("tc filter replace: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func applyTCUploadLimit(tcBin, iface, ip string, upKbps int) error {
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return fmt.Errorf("load tc ownership (%s): %w", iface, err)
	}
	qOut, qErr := exec.Command(tcBin, "qdisc", "show", "dev", iface).CombinedOutput()
	if qErr != nil {
		return fmt.Errorf("tc qdisc show dev %s: %w (%s)", iface, qErr, strings.TrimSpace(string(qOut)))
	}
	if inspectIngressQdisc(string(qOut)) && !ent.IngressOwned {
		return fmt.Errorf("refusing to modify foreign ingress qdisc on %s", iface)
	}
	if !inspectIngressQdisc(string(qOut)) {
		if out, err := exec.Command(tcBin, "qdisc", "add", "dev", iface, "handle", "ffff:", "ingress").CombinedOutput(); err != nil {
			return fmt.Errorf("tc qdisc add ingress dev %s: %w (%s)", iface, err, strings.TrimSpace(string(out)))
		}
		if err := recordOwnedIngress(iface); err != nil {
			return fmt.Errorf("persist tc ingress ownership (%s): %w", iface, err)
		}
		ent.IngressOwned = true
	}

	if _, bErr := ensureTCIngressLocalBypass(iface); bErr != nil {
		return fmt.Errorf("ensure tc ingress local bypass (%s): %w", iface, bErr)
	}

	ent, err = loadOwnedEntry(iface)
	if err != nil {
		return fmt.Errorf("reload tc ownership (%s): %w", iface, err)
	}
	ownedPrios := ent.ownedIngressPrioSet()

	fOut, fErr := exec.Command(tcBin, "filter", "show", "dev", iface, "parent", "ffff:").CombinedOutput()
	if fErr != nil {
		return fmt.Errorf("tc filter show dev %s parent ffff:: %w (%s)", iface, fErr, strings.TrimSpace(string(fOut)))
	}
	occupiedPrios := extractAllFilterPrios(string(fOut))

	prio := ent.IPIngressFilter[ip]
	if prio == 0 {
		preferred := tcIPFilterMinPrio + ipToClassID(ip)
		if preferred > tcIPFilterMaxPrio {
			preferred = tcIPFilterMinPrio
		}
		prio, err = allocateSafePrio(occupiedPrios, ownedPrios, preferred, tcIPFilterMinPrio, tcIPFilterMaxPrio, 0, -1)
		if err != nil {
			return fmt.Errorf("allocate tc ingress filter priority (%s, %s): %w", iface, ip, err)
		}
	}

	if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
		if e.IPIngressFilter == nil {
			e.IPIngressFilter = map[string]int{}
		}
		e.IPIngressFilter[ip] = prio
		e.IngressFilters = mergeInts(e.IngressFilters, []int{prio})
	}); err != nil {
		return fmt.Errorf("persist tc ingress artifacts (%s): %w", iface, err)
	}

	burstKB := upKbps / 8
	if burstKB < 32 {
		burstKB = 32
	}
	if out, err := exec.Command(tcBin, "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", fmt.Sprintf("%d", prio),
		"u32", "match", "ip", "src", ip+"/32", "police", "rate", fmt.Sprintf("%dkbit", upKbps),
		"burst", fmt.Sprintf("%dk", burstKB), "drop", "flowid", ":1").CombinedOutput(); err != nil {
		return fmt.Errorf("tc ingress police: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// removeTCDownloadLimit removes ONLY the durably recorded NetPilot root filter and class for ip.
func removeTCDownloadLimit(tcBin, iface, ip string) {
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return
	}
	prio := ent.IPRootFilter[ip]
	cls := ent.IPRootClass[ip]
	if prio == 0 && cls == "" {
		return
	}
	filterCleared := prio == 0
	if prio > 0 {
		if out, err := exec.Command(tcBin, "filter", "del", "dev", iface, "protocol", "ip", "parent", "1:", "prio", strconv.Itoa(prio)).CombinedOutput(); err == nil || isTCAbsentErr(out, err) {
			filterCleared = true
		}
	}
	classCleared := cls == ""
	if cls != "" && cls != "1:999" {
		if out, err := exec.Command(tcBin, "class", "del", "dev", iface, "classid", cls).CombinedOutput(); err == nil || isTCAbsentErr(out, err) {
			classCleared = true
		}
	}
	_ = updateOwnedEntry(iface, func(e *ifaceOwnership) {
		if filterCleared && prio > 0 {
			delete(e.IPRootFilter, ip)
			e.RootFilters = removeIntVal(e.RootFilters, prio)
		}
		if classCleared && cls != "" && cls != "1:999" {
			delete(e.IPRootClass, ip)
			e.RootClasses = removeStringVal(e.RootClasses, cls)
		}
	})
}

// removeTCUploadLimit removes ONLY the durably recorded NetPilot ingress filter for ip.
func removeTCUploadLimit(tcBin, iface, ip string) {
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return
	}
	prio := ent.IPIngressFilter[ip]
	if prio == 0 {
		return
	}
	if out, err := exec.Command(tcBin, "filter", "del", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", strconv.Itoa(prio)).CombinedOutput(); err == nil || isTCAbsentErr(out, err) {
		_ = updateOwnedEntry(iface, func(e *ifaceOwnership) {
			delete(e.IPIngressFilter, ip)
			e.IngressFilters = removeIntVal(e.IngressFilters, prio)
		})
	}
}

var localServicePorts = []string{"445", "139", "138", "137", "2049", "111"}

// ensureTCLocalBypass keeps Samba/NFS downloads and (by default) LAN-to-LAN downloads
// from being throttled by HTB egress classes without overwriting foreign filters.
func ensureTCLocalBypass(iface string) ([]int, error) {
	tcBin, err := exec.LookPath("tc")
	if err != nil {
		return nil, err
	}
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return nil, err
	}
	out, fErr := exec.Command(tcBin, "filter", "show", "dev", iface, "parent", "1:").CombinedOutput()
	if fErr != nil {
		return nil, fmt.Errorf("tc filter show dev %s parent 1:: %w", iface, fErr)
	}
	outStr := string(out)
	occupied := extractAllFilterPrios(outStr)
	owned := ent.ownedRootPrioSet()

	var prios []int
	newPorts := map[string]int{}
	for i, port := range localServicePorts {
		if existing, ok := ent.RootServicePrios[port]; ok {
			prios = append(prios, existing)
			continue
		}
		p, aErr := allocateSafePrio(occupied, owned, tcServiceBypassMinPrio+i, tcServiceBypassMinPrio, tcServiceBypassMaxPrio, tcBypassFallbackMin, tcBypassFallbackMax)
		if aErr != nil {
			return nil, fmt.Errorf("allocate root service bypass prio for port %s: %w", port, aErr)
		}
		newPorts[port] = p
		occupied[p] = true
		owned[p] = true
		prios = append(prios, p)
	}
	if len(newPorts) > 0 {
		if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
			if e.RootServicePrios == nil {
				e.RootServicePrios = map[string]int{}
			}
			for port, p := range newPorts {
				e.RootServicePrios[port] = p
				e.RootFilters = mergeInts(e.RootFilters, []int{p})
			}
		}); err != nil {
			return nil, err
		}
		for port, p := range newPorts {
			if fOut, err := exec.Command(tcBin, "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", strconv.Itoa(p),
				"u32", "match", "ip", "sport", port, "0xffff", "flowid", "1:999").CombinedOutput(); err != nil {
				return nil, fmt.Errorf("tc service bypass filter port %s prio %d: %w (%s)", port, p, err, strings.TrimSpace(string(fOut)))
			}
		}
	}
	lanPrios, lanErr := syncTCLANSubnetBypassOnIface(tcBin, iface, "1:", true, outStr)
	if lanErr != nil {
		return nil, lanErr
	}
	prios = append(prios, lanPrios...)
	return prios, nil
}

// ensureTCIngressLocalBypass keeps Samba/NFS uploads and (by default) LAN-to-LAN uploads
// from being throttled by ingress policing without overwriting foreign filters.
func ensureTCIngressLocalBypass(iface string) ([]int, error) {
	tcBin, err := exec.LookPath("tc")
	if err != nil {
		return nil, err
	}
	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return nil, err
	}
	out, fErr := exec.Command(tcBin, "filter", "show", "dev", iface, "parent", "ffff:").CombinedOutput()
	if fErr != nil {
		return nil, fmt.Errorf("tc filter show dev %s parent ffff:: %w", iface, fErr)
	}
	outStr := string(out)
	occupied := extractAllFilterPrios(outStr)
	owned := ent.ownedIngressPrioSet()

	var prios []int
	newPorts := map[string]int{}
	for i, port := range localServicePorts {
		if existing, ok := ent.IngServicePrios[port]; ok {
			prios = append(prios, existing)
			continue
		}
		p, aErr := allocateSafePrio(occupied, owned, tcServiceBypassMinPrio+i, tcServiceBypassMinPrio, tcServiceBypassMaxPrio, tcBypassFallbackMin, tcBypassFallbackMax)
		if aErr != nil {
			return nil, fmt.Errorf("allocate ingress service bypass prio for port %s: %w", port, aErr)
		}
		newPorts[port] = p
		occupied[p] = true
		owned[p] = true
		prios = append(prios, p)
	}
	if len(newPorts) > 0 {
		if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
			if e.IngServicePrios == nil {
				e.IngServicePrios = map[string]int{}
			}
			for port, p := range newPorts {
				e.IngServicePrios[port] = p
				e.IngressFilters = mergeInts(e.IngressFilters, []int{p})
			}
		}); err != nil {
			return nil, err
		}
		for port, p := range newPorts {
			if fOut, err := exec.Command(tcBin, "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", strconv.Itoa(p),
				"u32", "match", "ip", "dport", port, "0xffff", "action", "ok").CombinedOutput(); err != nil {
				return nil, fmt.Errorf("tc ingress service bypass filter port %s prio %d: %w (%s)", port, p, err, strings.TrimSpace(string(fOut)))
			}
		}
	}
	lanPrios, lanErr := syncTCLANSubnetBypassOnIface(tcBin, iface, "ffff:", false, outStr)
	if lanErr != nil {
		return nil, lanErr
	}
	prios = append(prios, lanPrios...)
	return prios, nil
}

// ExtractTCBypassPrefs extracts unique u32 filter priority values in [minPref, maxPref] from `tc filter show`.
func ExtractTCBypassPrefs(filterOut string, minPref, maxPref int) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range tcPrefRe.FindAllStringSubmatch(filterOut, -1) {
		if len(m) != 2 || seen[m[1]] {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n < minPref || n > maxPref {
			continue
		}
		seen[m[1]] = true
		out = append(out, m[1])
	}
	return out
}

// syncTCLANSubnetBypassOnIface synchronizes ONLY NetPilot's durably owned LAN bypass filters.
// Foreign filters in priorities 20-49 (or any other range) are NEVER deleted or overwritten.
func syncTCLANSubnetBypassOnIface(tcBin, iface, parent string, isEgress bool, existingFilterOut string) ([]int, error) {
	portalSigMu.Lock()
	limitLAN := limitLANTraffic
	cidrs := append([]string(nil), localSubnetsV4...)
	portalSigMu.Unlock()

	ent, err := loadOwnedEntry(iface)
	if err != nil {
		return nil, err
	}
	var ownedMap map[string]int
	var ownedAll map[int]bool
	if isEgress {
		ownedMap = ent.RootLANBypass
		ownedAll = ent.ownedRootPrioSet()
	} else {
		ownedMap = ent.IngLANBypass
		ownedAll = ent.ownedIngressPrioSet()
	}

	desiredSet := map[string]bool{}
	if !limitLAN {
		for _, cidr := range cidrs {
			desiredSet[cidr] = true
		}
	}

	// Delete ONLY durably owned LAN bypass filters that are no longer desired.
	var removedCIDRs []string
	for cidr, p := range ownedMap {
		if desiredSet[cidr] {
			continue
		}
		if dOut, dErr := exec.Command(tcBin, "filter", "del", "dev", iface, "parent", parent, "protocol", "ip", "prio", strconv.Itoa(p)).CombinedOutput(); dErr == nil || isTCAbsentErr(dOut, dErr) {
			removedCIDRs = append(removedCIDRs, cidr)
			delete(ownedAll, p)
		} else {
			return nil, fmt.Errorf("tc filter del owned LAN bypass %s prio %d: %w (%s)", cidr, p, dErr, strings.TrimSpace(string(dOut)))
		}
	}
	if len(removedCIDRs) > 0 {
		_ = updateOwnedEntry(iface, func(e *ifaceOwnership) {
			for _, cidr := range removedCIDRs {
				if isEgress {
					p := e.RootLANBypass[cidr]
					delete(e.RootLANBypass, cidr)
					e.RootFilters = removeIntVal(e.RootFilters, p)
				} else {
					p := e.IngLANBypass[cidr]
					delete(e.IngLANBypass, cidr)
					e.IngressFilters = removeIntVal(e.IngressFilters, p)
				}
			}
		})
	}
	if limitLAN {
		return nil, nil
	}

	occupied := extractAllFilterPrios(existingFilterOut)
	var prios []int
	newEntries := map[string]int{}
	for i, cidr := range cidrs {
		if existing, ok := ownedMap[cidr]; ok {
			prios = append(prios, existing)
			continue
		}
		p, aErr := allocateSafePrio(occupied, ownedAll, tcLANBypassMinPrio+i, tcLANBypassMinPrio, tcLANBypassMaxPrio, tcBypassFallbackMin, tcBypassFallbackMax)
		if aErr != nil {
			return nil, fmt.Errorf("allocate LAN bypass prio for %s: %w", cidr, aErr)
		}
		newEntries[cidr] = p
		occupied[p] = true
		ownedAll[p] = true
		prios = append(prios, p)
	}
	if len(newEntries) > 0 {
		if err := updateOwnedEntry(iface, func(e *ifaceOwnership) {
			for cidr, p := range newEntries {
				if isEgress {
					if e.RootLANBypass == nil {
						e.RootLANBypass = map[string]int{}
					}
					e.RootLANBypass[cidr] = p
					e.RootFilters = mergeInts(e.RootFilters, []int{p})
				} else {
					if e.IngLANBypass == nil {
						e.IngLANBypass = map[string]int{}
					}
					e.IngLANBypass[cidr] = p
					e.IngressFilters = mergeInts(e.IngressFilters, []int{p})
				}
			}
		}); err != nil {
			return nil, err
		}
		for cidr, p := range newEntries {
			prio := strconv.Itoa(p)
			if isEgress {
				if fOut, fErr := exec.Command(tcBin, "filter", "replace", "dev", iface, "protocol", "ip", "parent", "1:", "prio", prio,
					"u32", "match", "ip", "src", cidr, "flowid", "1:999").CombinedOutput(); fErr != nil {
					return nil, fmt.Errorf("tc egress LAN bypass %s prio %d: %w (%s)", cidr, p, fErr, strings.TrimSpace(string(fOut)))
				}
			} else {
				if fOut, fErr := exec.Command(tcBin, "filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", prio,
					"u32", "match", "ip", "dst", cidr, "action", "ok").CombinedOutput(); fErr != nil {
					return nil, fmt.Errorf("tc ingress LAN bypass %s prio %d: %w (%s)", cidr, p, fErr, strings.TrimSpace(string(fOut)))
				}
			}
		}
	}
	return prios, nil
}

func syncAllTCLANSubnetBypass(ifaces []string) {
	tcBin, err := exec.LookPath("tc")
	if err != nil {
		return
	}
	for _, ifc := range ifaces {
		ifc = strings.TrimSpace(ifc)
		if ifc == "" {
			continue
		}
		ent, lErr := loadOwnedEntry(ifc)
		if lErr != nil {
			continue
		}
		if ent.RootOwned {
			if out, err := exec.Command(tcBin, "filter", "show", "dev", ifc, "parent", "1:").Output(); err == nil {
				_, _ = syncTCLANSubnetBypassOnIface(tcBin, ifc, "1:", true, string(out))
			}
		}
		if ent.IngressOwned {
			if out, err := exec.Command(tcBin, "filter", "show", "dev", ifc, "parent", "ffff:").Output(); err == nil {
				_, _ = syncTCLANSubnetBypassOnIface(tcBin, ifc, "ffff:", false, string(out))
			}
		}
	}
}

// RemoveLimit clears tc filters/classes and nft rate-limit rules for an IP.
func RemoveLimit(iface, ip string) {
	if ip == "" {
		return
	}
	key := limitCacheKey(iface, ip)
	portalSigMu.Lock()
	if cur, ok := appliedLimits[key]; ok && cur == "0:0" {
		portalSigMu.Unlock()
		return
	}
	portalSigMu.Unlock()

	if iface != "" {
		if tcBin, err := exec.LookPath("tc"); err == nil {
			removeTCDownloadLimit(tcBin, iface, ip)
			removeTCUploadLimit(tcBin, iface, ip)
		}
	}
	_ = deleteRulesByIP("down_limit", ip)
	_ = deleteRulesByIP("up_limit", ip)
	portalSigMu.Lock()
	appliedLimits[key] = "0:0"
	portalSigMu.Unlock()
}

// ClearClientRules removes nft block, rate-limit, and accounting rules for an unmanaged IP.
func ClearClientRules(ip string) {
	if ip == "" {
		return
	}
	portalSigMu.Lock()
	delete(allowedCache, ip)
	delete(blockedCache, ip)
	for k := range appliedLimits {
		if strings.HasSuffix(k, "|"+ip) {
			delete(appliedLimits, k)
		}
	}
	portalSigMu.Unlock()
	if _, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "blocked_ips", "{", ip, "}").Run()
		_ = deleteRulesByIP("blocked", ip)
		_ = deleteRulesByIP("down_limit", ip)
		_ = deleteRulesByIP("up_limit", ip)
		_ = deleteRulesByIP("accounting_dl", ip)
		_ = deleteRulesByIP("accounting_ul", ip)
	}
}

// CalcNftRateLimit converts kbps to exact bytes/second (minimum 125 B/s = 1 kbps)
// and a balanced token-bucket burst (~250ms, clamped to [3000, 262144] bytes).
func CalcNftRateLimit(kbps int) (bytesPerSec int, burstBytes int) {
	bytesPerSec = kbps * 125
	if bytesPerSec < 125 {
		bytesPerSec = 125
	}
	burstBytes = bytesPerSec / 4
	if burstBytes < 3000 {
		burstBytes = 3000
	}
	if burstBytes > 262144 {
		burstBytes = 262144
	}
	return bytesPerSec, burstBytes
}

func ensurePostroutingChain(chain, prio string) {
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", chain, "{", "type", "filter", "hook", "postrouting", "priority", prio, ";", "policy", "accept", ";", "}").Run()
}

func buildNftLimitArgs(chain, dirMatch, peerMatch, ip string, bps, burst int, limitLAN bool, comment string) []string {
	args := []string{"add", "rule", "inet", "netpilot", chain, "ip", dirMatch, ip}
	if !limitLAN {
		args = append(args, "ip", peerMatch, "!=", "@local_nets")
	}
	args = append(args,
		"fib", peerMatch, "type", "!=", "local",
		"limit", "rate", "over", strconv.Itoa(bps), "bytes/second", "burst", strconv.Itoa(burst), "bytes",
		"drop", "comment", comment)
	return args
}

func applyNftUploadLimit(ip string, upKbps int) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return err
	}
	ensureNftTable()
	ensurePreroutingChain("up_limit", "-180")
	bps, burst := CalcNftRateLimit(upKbps)
	cmt := fmt.Sprintf("np_uplim_%s_%d", ip, bps)
	if hasRuleInChain("up_limit", `"`+cmt+`"`) {
		return nil
	}
	portalSigMu.Lock()
	limitLAN := limitLANTraffic
	portalSigMu.Unlock()
	_ = deleteRulesByIP("up_limit", ip)
	out, err := exec.Command("nft", buildNftLimitArgs("up_limit", "saddr", "daddr", ip, bps, burst, limitLAN, cmt)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft up_limit (%s): %w (%s)", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func applyNftDownloadLimit(ip string, downKbps int) error {
	if _, err := exec.LookPath("nft"); err != nil {
		return err
	}
	ensureNftTable()
	// Run before accounting_dl (150) so dropped excess retransmits do not burn client quota.
	ensurePostroutingChain("down_limit", "145")
	bps, burst := CalcNftRateLimit(downKbps)
	cmt := fmt.Sprintf("np_dnlim_%s_%d", ip, bps)
	if hasRuleInChain("down_limit", `"`+cmt+`"`) {
		return nil
	}
	portalSigMu.Lock()
	limitLAN := limitLANTraffic
	portalSigMu.Unlock()
	_ = deleteRulesByIP("down_limit", ip)
	out, err := exec.Command("nft", buildNftLimitArgs("down_limit", "daddr", "saddr", ip, bps, burst, limitLAN, cmt)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft down_limit (%s): %w (%s)", ip, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ensurePreroutingChain(chain, prio string) {
	if out, err := exec.Command("nft", "list", "chain", "inet", "netpilot", chain).Output(); err == nil {
		if strings.Contains(string(out), "hook forward") {
			_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", chain).Run()
			_ = exec.Command("nft", "delete", "chain", "inet", "netpilot", chain).Run()
		}
	}
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", chain, "{", "type", "filter", "hook", "prerouting", "priority", prio, ";", "policy", "accept", ";", "}").Run()
}

func ensureNftTable() {
	portalSigMu.Lock()
	if nftTableEnsured {
		portalSigMu.Unlock()
		return
	}
	portalSigMu.Unlock()

	// Migrate legacy hook-forward chains if present before batch-creating base chains.
	for _, spec := range []struct {
		chain string
		prio  string
	}{
		{"blocked", "-200"},
		{"accounting_ul", "-190"},
	} {
		if out, err := exec.Command("nft", "list", "chain", "inet", "netpilot", spec.chain).Output(); err == nil {
			if strings.Contains(string(out), "hook forward") {
				_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", spec.chain).Run()
				_ = exec.Command("nft", "delete", "chain", "inet", "netpilot", spec.chain).Run()
			}
		}
	}

	// Run before Passwall/Passwall2 mangle (-151) & dstnat (-101) so TPROXY/REDIRECT traffic is still metered and blocked.
	batch := strings.Join([]string{
		"add table inet netpilot",
		"add set inet netpilot allowed_macs { type ether_addr; }",
		"add set inet netpilot blocked_macs { type ether_addr; }",
		"add set inet netpilot blocked_ips { type ipv4_addr; }",
		"add set inet netpilot local_nets { type ipv4_addr; flags interval; }",
		"add set inet netpilot local_nets6 { type ipv6_addr; flags interval; }",
		"add set inet netpilot wg_macs { type ether_addr; }",
		"add set inet netpilot wg_ips { type ipv4_addr; flags interval; }",
		"add set inet netpilot wg_ips6 { type ipv6_addr; flags interval; }",
		"add chain inet netpilot blocked { type filter hook prerouting priority -200; policy accept; }",
		"add chain inet netpilot accounting_ul { type filter hook prerouting priority -190; policy accept; }",
		"add chain inet netpilot accounting_dl { type filter hook postrouting priority 150; policy accept; }",
	}, "\n") + "\n"

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(batch)
	if err := cmd.Run(); err == nil {
		portalSigMu.Lock()
		nftTableEnsured = true
		portalSigMu.Unlock()
		return
	}

	// Fallback for restricted nft environments if batch execution fails.
	_ = exec.Command("nft", "add", "table", "inet", "netpilot").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "allowed_macs", "{", "type", "ether_addr", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "blocked_macs", "{", "type", "ether_addr", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "blocked_ips", "{", "type", "ipv4_addr", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "local_nets", "{", "type", "ipv4_addr", ";", "flags", "interval", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "local_nets6", "{", "type", "ipv6_addr", ";", "flags", "interval", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "wg_macs", "{", "type", "ether_addr", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "wg_ips", "{", "type", "ipv4_addr", ";", "flags", "interval", ";", "}").Run()
	_ = exec.Command("nft", "add", "set", "inet", "netpilot", "wg_ips6", "{", "type", "ipv6_addr", ";", "flags", "interval", ";", "}").Run()
	ensurePreroutingChain("blocked", "-200")
	ensurePreroutingChain("accounting_ul", "-190")
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "accounting_dl", "{", "type", "filter", "hook", "postrouting", "priority", "150", ";", "policy", "accept", ";", "}").Run()
	portalSigMu.Lock()
	nftTableEnsured = true
	portalSigMu.Unlock()
}

// AllowClient adds a MAC/IP to the captive portal allowlist, unblocks it from @blocked_macs/@blocked_ips,
// and creates nft byte counters for Internet/Passwall/VPN quota tracking.
func AllowClient(mac, ip string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	if mac == "" && ip == "" {
		return nil
	}
	cacheKey := ip
	if cacheKey == "" {
		cacheKey = "mac:" + mac
	}
	portalSigMu.Lock()
	if nftTableEnsured {
		if prev, ok := allowedCache[cacheKey]; ok && prev == mac {
			portalSigMu.Unlock()
			return nil
		}
	}
	portalSigMu.Unlock()

	if _, err := exec.LookPath("nft"); err == nil {
		ensureNftTable()
		if mac != "" {
			_ = exec.Command("nft", "add", "element", "inet", "netpilot", "allowed_macs", "{", mac, "}").Run()
			_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "blocked_macs", "{", mac, "}").Run()
			_ = deleteRulesContaining("blocked", `"np_blkm_`+mac+`"`)
		}
		if ip != "" {
			_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "blocked_ips", "{", ip, "}").Run()
			_ = deleteRulesByIP("blocked", ip)
			if !hasRuleInChain("accounting_dl", `"np_dl_`+ip+`"`) {
				_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "accounting_dl", "ip", "daddr", ip, "counter", "comment", "np_dl_"+ip).Run()
			}
			if !hasRuleInChain("accounting_ul", `"np_ul_`+ip+`"`) {
				_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "accounting_ul", "ip", "saddr", ip, "counter", "comment", "np_ul_"+ip).Run()
			}
		}
		portalSigMu.Lock()
		delete(blockedCache, cacheKey)
		if mac != "" {
			delete(blockedCache, "mac:"+mac)
		}
		allowedCache[cacheKey] = mac
		portalSigMu.Unlock()
		return nil
	}
	if _, err := exec.LookPath("iptables"); err == nil && mac != "" {
		err := exec.Command("iptables", "-t", "nat", "-I", "PREROUTING", "1", "-m", "mac", "--mac-source", mac, "-m", "comment", "--comment", "netpilot", "-j", "ACCEPT").Run()
		if err == nil {
			portalSigMu.Lock()
			delete(blockedCache, cacheKey)
			allowedCache[cacheKey] = mac
			portalSigMu.Unlock()
		}
		return err
	}
	return nil
}

// BlockClient removes a MAC from allowlist and adds MAC/IP to @blocked_macs/@blocked_ips so
// blocked_client enforces the admin's local/Samba/NFS policy while dropping Internet, Passwall, and VPN traffic.
func BlockClient(mac, ip string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	ip = strings.TrimSpace(ip)
	if mac == "" && ip == "" {
		return nil
	}
	cacheKey := ip
	if cacheKey == "" {
		cacheKey = "mac:" + mac
	}
	portalSigMu.Lock()
	if nftTableEnsured {
		if prev, ok := blockedCache[cacheKey]; ok && prev == mac {
			portalSigMu.Unlock()
			return nil
		}
	}
	portalSigMu.Unlock()

	if _, err := exec.LookPath("nft"); err == nil {
		ensureNftTable()
		if mac != "" {
			_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "allowed_macs", "{", mac, "}").Run()
			_ = exec.Command("nft", "add", "element", "inet", "netpilot", "blocked_macs", "{", mac, "}").Run()
		}
		if ip != "" {
			_ = exec.Command("nft", "add", "element", "inet", "netpilot", "blocked_ips", "{", ip, "}").Run()
		}
		portalSigMu.Lock()
		delete(allowedCache, cacheKey)
		if mac != "" {
			delete(allowedCache, "mac:"+mac)
		}
		blockedCache[cacheKey] = mac
		portalSigMu.Unlock()
		return nil
	}
	if _, err := exec.LookPath("iptables"); err == nil && mac != "" {
		err := exec.Command("iptables", "-t", "nat", "-D", "PREROUTING", "-m", "mac", "--mac-source", mac, "-m", "comment", "--comment", "netpilot", "-j", "ACCEPT").Run()
		if err == nil {
			portalSigMu.Lock()
			delete(allowedCache, cacheKey)
			blockedCache[cacheKey] = mac
			portalSigMu.Unlock()
		}
		return err
	}
	return nil
}

// ClearClientRulesForMAC removes MAC-level anti-spoof/IPv6 block entries.
func ClearClientRulesForMAC(mac string) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return
	}
	portalSigMu.Lock()
	delete(allowedCache, "mac:"+mac)
	delete(blockedCache, "mac:"+mac)
	for k, v := range blockedCache {
		if v == mac {
			delete(blockedCache, k)
		}
	}
	portalSigMu.Unlock()
	if _, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "blocked_macs", "{", mac, "}").Run()
		_ = deleteRulesContaining("blocked", `"np_blkm_`+mac+`"`)
	}
}

// ParseAccountingChain extracts per-IP byte counters from an `nft -a list chain` dump
// for `accounting_dl` (`dl=true`) or `accounting_ul` (`dl=false`).
func ParseAccountingChain(chainOut string, dl bool) map[string]int64 {
	re := acctULRe
	if dl {
		re = acctDLRe
	}
	matches := re.FindAllStringSubmatch(chainOut, -1)
	if len(matches) == 0 {
		return map[string]int64{}
	}
	res := make(map[string]int64, len(matches))
	for _, m := range matches {
		if len(m) != 3 {
			continue
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err == nil {
			res[m[2]] = n
		}
	}
	return res
}

// ReadAllClientBytes dumps accounting_dl and accounting_ul once each and returns per-IP byte maps.
func ReadAllClientBytes() (dl map[string]int64, ul map[string]int64) {
	dl = map[string]int64{}
	ul = map[string]int64{}
	if out, err := exec.Command("nft", "-a", "list", "chain", "inet", "netpilot", "accounting_dl").Output(); err == nil {
		dl = ParseAccountingChain(string(out), true)
	}
	if out, err := exec.Command("nft", "-a", "list", "chain", "inet", "netpilot", "accounting_ul").Output(); err == nil {
		ul = ParseAccountingChain(string(out), false)
	}
	return dl, ul
}

// ReadClientBytes reads total (download + upload) bytes counted by nft for direct and proxied traffic of the given IP.
func ReadClientBytes(ip string) (bytesIn int64, bytesOut int64) {
	dl, ul := ReadAllClientBytes()
	return dl[ip], ul[ip]
}

func hasRuleInChain(chain, needle string) bool {
	out, err := exec.Command("nft", "list", "chain", "inet", "netpilot", chain).Output()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), needle)
}

func lineMatchesIP(line, ip string) bool {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false
	}
	start := 0
	for {
		idx := strings.Index(line[start:], ip)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(ip)
		leftOK := pos == 0 || !isIPChar(line[pos-1])
		rightOK := end == len(line) || !isIPChar(line[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isIPChar(b byte) bool {
	return (b >= '0' && b <= '9') || b == '.'
}

func deleteRulesContaining(chain, needle string) error {
	out, err := exec.Command("nft", "-a", "list", "chain", "inet", "netpilot", chain).Output()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, needle) {
			if m := nftHandleRe.FindStringSubmatch(line); len(m) == 2 {
				_ = exec.Command("nft", "delete", "rule", "inet", "netpilot", chain, "handle", m[1]).Run()
			}
		}
	}
	return nil
}

func deleteRulesByIP(chain, ip string) error {
	out, err := exec.Command("nft", "-a", "list", "chain", "inet", "netpilot", chain).Output()
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if lineMatchesIP(line, ip) {
			if m := nftHandleRe.FindStringSubmatch(line); len(m) == 2 {
				_ = exec.Command("nft", "delete", "rule", "inet", "netpilot", chain, "handle", m[1]).Run()
			}
		}
	}
	return nil
}

func ipToClassID(ip string) int {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return 100
	}
	var c, d int
	_, _ = fmt.Sscanf(parts[2], "%d", &c)
	_, _ = fmt.Sscanf(parts[3], "%d", &d)
	id := (c&0xff)*256 + (d & 0xff)
	if id < 2 {
		id = 2
	}
	if id == 0x999 || id >= 0xffff {
		id++
		if id >= 0xffff {
			id = 2
		}
	}
	return id
}

// SyncWalledGarden refreshes nftables walled-garden sets (@wg_macs, @wg_ips, @wg_ips6).
func SyncWalledGarden(macs, ips4, ips6 []string) {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	sort.Strings(macs)
	sort.Strings(ips4)
	sort.Strings(ips6)
	sig := strings.Join(macs, ",") + "|" + strings.Join(ips4, ",") + "|" + strings.Join(ips6, ",")
	portalSigMu.Lock()
	if sig == lastWGSig {
		portalSigMu.Unlock()
		return
	}
	lastWGSig = sig
	portalSigMu.Unlock()

	ensureNftTable()
	for _, setSpec := range []struct {
		name string
		vals []string
	}{
		{"wg_macs", macs},
		{"wg_ips", ips4},
		{"wg_ips6", ips6},
	} {
		_ = exec.Command("nft", "flush", "set", "inet", "netpilot", setSpec.name).Run()
		for _, v := range setSpec.vals {
			v = strings.TrimSpace(v)
			if v != "" {
				_ = exec.Command("nft", "add", "element", "inet", "netpilot", setSpec.name, "{", v, "}").Run()
			}
		}
	}
}

// EnablePortalFirewall installs nftables captive-portal HTTP redirection (port 80 -> portal HTTP port)
// and rejects unauthenticated forwarding (using TCP RST for fast HTTPS fallback) on the specified
// LAN/WLAN interfaces while allowing DNS (UDP/TCP 53), DHCPv4/v6, Walled Garden, and @allowed_macs.
// It only rebuilds chains when the interface/port signature changes to avoid 5s flush race windows.
func EnablePortalFirewall(ifaces []string, httpPort string) {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	if strings.TrimSpace(httpPort) == "" {
		httpPort = "8085"
	}
	var clean []string
	for _, ifc := range ifaces {
		if t := strings.TrimSpace(ifc); t != "" {
			clean = append(clean, t)
		}
	}
	sig := strings.Join(clean, ",") + "@" + httpPort
	portalSigMu.Lock()
	unchanged := sig == lastPortalSig && nftTableEnsured
	portalSigMu.Unlock()
	if unchanged {
		return
	}
	ensureNftTable()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "portal_nat", "{", "type", "nat", "hook", "prerouting", "priority", "dstnat", "-", "5", ";", "policy", "accept", ";", "}").Run()
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "portal_nat").Run()
	_ = exec.Command("nft", "add", "chain", "inet", "netpilot", "portal_fwd", "{", "type", "filter", "hook", "forward", "priority", "-5", ";", "policy", "accept", ";", "}").Run()
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "portal_fwd").Run()
	for _, ifc := range clean {
		// NAT bypass for walled garden & authenticated MACs, then redirect HTTP port 80
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_nat", "iifname", ifc, "ether", "saddr", "@allowed_macs", "return").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_nat", "iifname", ifc, "ether", "saddr", "@wg_macs", "return").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_nat", "iifname", ifc, "ip", "daddr", "@wg_ips", "return").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_nat", "iifname", ifc, "ip6", "daddr", "@wg_ips6", "return").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_nat",
			"iifname", ifc, "fib", "daddr", "type", "!=", "local",
			"tcp", "dport", "80", "redirect", "to", ":"+httpPort).Run()

		// Forward allow: DNS (UDP/TCP 53), DHCPv4 (67/68), DHCPv6 (546/547), authenticated & walled garden
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "udp", "dport", "{", "53", ",", "67", ",", "68", ",", "546", ",", "547", "}", "accept").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "tcp", "dport", "53", "accept").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "ether", "saddr", "@allowed_macs", "accept").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "ether", "saddr", "@wg_macs", "accept").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "ip", "daddr", "@wg_ips", "accept").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "ip6", "daddr", "@wg_ips6", "accept").Run()
		// Fast reject unauthenticated TCP (HTTPS 443) with RST and others with ICMP unreachable
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "meta", "l4proto", "tcp", "reject", "with", "tcp", "reset").Run()
		_ = exec.Command("nft", "add", "rule", "inet", "netpilot", "portal_fwd",
			"iifname", ifc, "reject").Run()
	}
	portalSigMu.Lock()
	lastPortalSig = sig
	portalSigMu.Unlock()
}

// DisablePortalFirewall removes captive-portal redirect/reject chains when operating in quota_only mode.
func DisablePortalFirewall() {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	portalSigMu.Lock()
	lastPortalSig = ""
	portalSigMu.Unlock()
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "portal_nat").Run()
	_ = exec.Command("nft", "delete", "chain", "inet", "netpilot", "portal_nat").Run()
	_ = exec.Command("nft", "flush", "chain", "inet", "netpilot", "portal_fwd").Run()
	_ = exec.Command("nft", "delete", "chain", "inet", "netpilot", "portal_fwd").Run()
}

// ResetAllowedMACs replaces the nft allowed_macs set with only the specified MAC addresses.
func ResetAllowedMACs(macs []string) {
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	ensureNftTable()
	_ = exec.Command("nft", "flush", "set", "inet", "netpilot", "allowed_macs").Run()
	for _, mac := range macs {
		mac = strings.TrimSpace(mac)
		if mac != "" {
			_ = exec.Command("nft", "add", "element", "inet", "netpilot", "allowed_macs", "{", mac, "}").Run()
		}
	}
	portalSigMu.Lock()
	allowedCache = map[string]string{}
	portalSigMu.Unlock()
}

// RemoveAllowedMAC deletes a client MAC from the captive-portal allowlist (used on explicit logout)
// without adding a permanent Mode-A blocked drop rule so the client cleanly returns to the portal login.
func RemoveAllowedMAC(mac string) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if mac == "" {
		return
	}
	portalSigMu.Lock()
	delete(allowedCache, "mac:"+mac)
	for k, v := range allowedCache {
		if v == mac {
			delete(allowedCache, k)
		}
	}
	portalSigMu.Unlock()
	if _, err := exec.LookPath("nft"); err == nil {
		ensureNftTable()
		_ = exec.Command("nft", "delete", "element", "inet", "netpilot", "allowed_macs", "{", mac, "}").Run()
		return
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		_ = exec.Command("iptables", "-t", "nat", "-D", "PREROUTING", "-m", "mac", "--mac-source", mac, "-m", "comment", "--comment", "netpilot", "-j", "ACCEPT").Run()
	}
}

// ShouldDeleteRootHTB reports whether `tc class show dev <iface>` contains NetPilot's default 1:999 HTB class.
func ShouldDeleteRootHTB(classShowOut string) bool {
	return strings.Contains(classShowOut, "htb 1:999 ") || strings.HasSuffix(strings.TrimSpace(classShowOut), "htb 1:999")
}

// ShouldDeleteIngress reports whether `tc filter show dev <iface> parent ffff:` contains NetPilot's Samba bypass filter.
func ShouldDeleteIngress(filterShowOut string) bool {
	low := strings.ToLower(filterShowOut)
	return strings.Contains(low, "pref 10 ") && strings.Contains(low, "01bd")
}

const defaultCleanupTimeout = 10 * time.Second

func runCleanupCmdCtx(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// CleanupAll removes the `inet netpilot` nftables table (all portal, quota, block, accounting, and PBR chains/sets),
// removes NetPilot-owned `tc` qdiscs on the given interfaces, and clears NetPilot-tagged legacy iptables rules.
func CleanupAll(ifaces []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCleanupTimeout)
	defer cancel()
	return CleanupAllContext(ctx, ifaces)
}

// CleanupOptions specifies which utilities are required to prove NetPilot-owned state absent.
type CleanupOptions struct {
	RequireTC  bool
	RequireNFT bool
}

// CleanupAllContext runs tc/nft/iptables cleanup under one shared Context deadline,
// checking ctx before each subprocess and returning all joined errors.
// When interfaces are supplied, missing `tc` is reported as incomplete cleanup;
// missing `nft` is reported as incomplete because `inet netpilot` may remain.
// Legacy `iptables` is optional and cleaned only when installed.
func CleanupAllContext(ctx context.Context, ifaces []string) error {
	return CleanupAllContextOpts(ctx, ifaces, CleanupOptions{
		RequireTC:  len(ifaces) > 0,
		RequireNFT: true,
	})
}

// CleanupAllContextOpts runs tc/nft/iptables cleanup under ctx with explicit required-utility flags.
// It merges any durably tracked NetPilot-owned interfaces from tc-recovery.json with ifaces
// so interfaces removed from current configuration are still inspected and cleaned up.
func CleanupAllContextOpts(ctx context.Context, ifaces []string, opts CleanupOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	InvalidateCache()

	var errs []error
	recPath := currentRecoveryFilePath()
	rec, recExists, recErr := loadRecoveryRecord(recPath)
	if recErr != nil {
		// Fail closed: corrupt/unreadable TC recovery inventory implies TC state may remain.
		errs = append(errs, recErr)
	}

	ifaceSet := map[string]bool{}
	legacySet := map[string]bool{}
	entries := map[string]ifaceOwnership{}
	for _, ifc := range ifaces {
		if t := strings.TrimSpace(ifc); t != "" {
			ifaceSet[t] = true
		}
	}
	if recErr == nil {
		for _, ifc := range rec.Ifaces {
			if t := strings.TrimSpace(ifc); t != "" {
				ifaceSet[t] = true
				legacySet[t] = true
			}
		}
		for ifc, ent := range rec.Entries {
			if t := strings.TrimSpace(ifc); t != "" && !ent.empty() {
				ifaceSet[t] = true
				entries[t] = ent
			}
		}
	}
	allIfaces := make([]string, 0, len(ifaceSet))
	for ifc := range ifaceSet {
		allIfaces = append(allIfaces, ifc)
	}
	sort.Strings(allIfaces)

	hasDurableTC := len(entries) > 0 || len(legacySet) > 0 || recErr != nil
	requireTC := (opts.RequireTC && len(ifaces) > 0) || hasDurableTC
	remainingEntries := map[string]ifaceOwnership{}
	for ifc, ent := range entries {
		remainingEntries[ifc] = ent
	}
	remainingLegacy := map[string]bool{}
	for ifc := range legacySet {
		remainingLegacy[ifc] = true
	}

	if _, err := exec.LookPath("tc"); err != nil {
		if requireTC {
			errs = append(errs, fmt.Errorf("tc binary unavailable while NetPilot qdiscs/filters may remain: %w", err))
		}
	} else {
		for _, ifc := range allIfaces {
			if err := ctx.Err(); err != nil {
				errs = append(errs, fmt.Errorf("tc cleanup canceled before %s: %w", ifc, err))
				break
			}
			ent := entries[ifc]
			isLegacy := legacySet[ifc]

			// Legacy interface entry without explicit root/ingress ownership: never blindly delete qdiscs.
			if isLegacy && ent.empty() {
				ambig := false
				if out, err := runCleanupCmdCtx(ctx, "tc", "class", "show", "dev", ifc); err != nil {
					ambig = true
					errs = append(errs, fmt.Errorf("tc class show dev %s: %w (%s)", ifc, err, strings.TrimSpace(string(out))))
				} else if ShouldDeleteRootHTB(string(out)) {
					ambig = true
					errs = append(errs, fmt.Errorf("ambiguous root HTB ownership on %s; preserving qdisc for safety", ifc))
				}
				if out, err := runCleanupCmdCtx(ctx, "tc", "filter", "show", "dev", ifc, "parent", "ffff:"); err != nil {
					ambig = true
					errs = append(errs, fmt.Errorf("tc filter show dev %s ingress: %w (%s)", ifc, err, strings.TrimSpace(string(out))))
				} else if ShouldDeleteIngress(string(out)) {
					ambig = true
					errs = append(errs, fmt.Errorf("ambiguous ingress qdisc ownership on %s; preserving qdisc for safety", ifc))
				}
				if !ambig {
					delete(remainingLegacy, ifc)
				}
				continue
			}

			// If interface is only in current config (no durable NetPilot ownership), do NOT delete qdiscs!
			if ent.empty() {
				continue
			}

			nextEnt := ent
			// --- ROOT cleanup (only when NetPilot durably owns root qdisc/artifacts) ---
			if ent.RootOwned || len(ent.RootClasses) > 0 || len(ent.RootFilters) > 0 {
				var remFilters []int
				for _, prio := range ent.RootFilters {
					if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "filter", "del", "dev", ifc, "protocol", "ip", "parent", "1:", "prio", strconv.Itoa(prio)); dErr != nil && !isTCAbsentErr(dOut, dErr) {
						remFilters = append(remFilters, prio)
						errs = append(errs, fmt.Errorf("tc filter del dev %s root prio %d: %w (%s)", ifc, prio, dErr, strings.TrimSpace(string(dOut))))
					}
				}
				nextEnt.RootFilters = remFilters
				if len(remFilters) == 0 {
					nextEnt.IPRootFilter = nil
					nextEnt.RootServicePrios = nil
					nextEnt.RootLANBypass = nil
				}

				var remClasses []string
				var defaultClass []string
				for _, cls := range ent.RootClasses {
					if cls == "1:999" {
						defaultClass = append(defaultClass, cls)
						continue
					}
					if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "class", "del", "dev", ifc, "classid", cls); dErr != nil && !isTCAbsentErr(dOut, dErr) {
						remClasses = append(remClasses, cls)
						errs = append(errs, fmt.Errorf("tc class del dev %s classid %s: %w (%s)", ifc, cls, dErr, strings.TrimSpace(string(dOut))))
					}
				}
				for _, cls := range defaultClass {
					if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "class", "del", "dev", ifc, "classid", cls); dErr != nil && !isTCAbsentErr(dOut, dErr) {
						remClasses = append(remClasses, cls)
						errs = append(errs, fmt.Errorf("tc class del dev %s classid %s: %w (%s)", ifc, cls, dErr, strings.TrimSpace(string(dOut))))
					}
				}
				nextEnt.RootClasses = remClasses
				if len(remClasses) == 0 {
					nextEnt.IPRootClass = nil
					nextEnt.DefaultRootClass = ""
				}

				if ent.RootOwned && len(remFilters) == 0 && len(remClasses) == 0 {
					cOut, cErr := runCleanupCmdCtx(ctx, "tc", "class", "show", "dev", ifc)
					fOut, fErr := runCleanupCmdCtx(ctx, "tc", "filter", "show", "dev", ifc, "parent", "1:")
					switch {
					case cErr != nil:
						errs = append(errs, fmt.Errorf("tc class show dev %s: %w (%s)", ifc, cErr, strings.TrimSpace(string(cOut))))
					case fErr != nil:
						errs = append(errs, fmt.Errorf("tc filter show dev %s parent 1:: %w (%s)", ifc, fErr, strings.TrimSpace(string(fOut))))
					case hasAnyNonEmptyLine(string(cOut)) || hasAnyNonEmptyLine(string(fOut)):
						// Foreign classes/filters share this qdisc: preserve qdisc!
						errs = append(errs, fmt.Errorf("preserving root qdisc on %s: unrelated classes or filters remain", ifc))
					default:
						if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "qdisc", "del", "dev", ifc, "root"); dErr != nil && !isTCAbsentErr(dOut, dErr) {
							errs = append(errs, fmt.Errorf("tc qdisc del dev %s root: %w (%s)", ifc, dErr, strings.TrimSpace(string(dOut))))
						} else {
							nextEnt.RootOwned = false
						}
					}
				}
			}

			// --- INGRESS cleanup (only when NetPilot durably owns ingress qdisc/artifacts) ---
			if ent.IngressOwned || len(ent.IngressFilters) > 0 {
				if err := ctx.Err(); err != nil {
					errs = append(errs, fmt.Errorf("tc ingress cleanup canceled before %s: %w", ifc, err))
					remainingEntries[ifc] = nextEnt
					break
				}
				var remIFilters []int
				for _, prio := range ent.IngressFilters {
					if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "filter", "del", "dev", ifc, "parent", "ffff:", "protocol", "ip", "prio", strconv.Itoa(prio)); dErr != nil && !isTCAbsentErr(dOut, dErr) {
						remIFilters = append(remIFilters, prio)
						errs = append(errs, fmt.Errorf("tc filter del dev %s ingress prio %d: %w (%s)", ifc, prio, dErr, strings.TrimSpace(string(dOut))))
					}
				}
				nextEnt.IngressFilters = remIFilters
				if len(remIFilters) == 0 {
					nextEnt.IPIngressFilter = nil
					nextEnt.IngServicePrios = nil
					nextEnt.IngLANBypass = nil
				}

				if ent.IngressOwned && len(remIFilters) == 0 {
					fOut, fErr := runCleanupCmdCtx(ctx, "tc", "filter", "show", "dev", ifc, "parent", "ffff:")
					switch {
					case fErr != nil:
						errs = append(errs, fmt.Errorf("tc filter show dev %s ingress: %w (%s)", ifc, fErr, strings.TrimSpace(string(fOut))))
					case hasAnyNonEmptyLine(string(fOut)):
						// Foreign ingress filters remain: preserve ingress qdisc!
						errs = append(errs, fmt.Errorf("preserving ingress qdisc on %s: unrelated filters remain", ifc))
					default:
						if dOut, dErr := runCleanupCmdCtx(ctx, "tc", "qdisc", "del", "dev", ifc, "ingress"); dErr != nil && !isTCAbsentErr(dOut, dErr) {
							errs = append(errs, fmt.Errorf("tc qdisc del dev %s ingress: %w (%s)", ifc, dErr, strings.TrimSpace(string(dOut))))
						} else {
							nextEnt.IngressOwned = false
						}
					}
				}
			}

			if nextEnt.empty() {
				delete(remainingEntries, ifc)
			} else {
				remainingEntries[ifc] = nextEnt
			}
		}
	}

	// Update durable TC interface inventory (never overwrite corrupt evidence).
	if recErr == nil {
		var remLegList []string
		for ifc := range remainingLegacy {
			remLegList = append(remLegList, ifc)
		}
		sort.Strings(remLegList)
		recoveryMu.Lock()
		if len(remainingEntries) == 0 && len(remLegList) == 0 {
			if recExists {
				if rErr := removeRecoveryRecord(recPath); rErr != nil {
					errs = append(errs, rErr)
				}
			}
		} else {
			updated := recoveryRecord{
				Version: recoveryRecordVersion,
				Ifaces:  remLegList,
				Entries: remainingEntries,
			}
			if sErr := saveRecoveryRecord(recPath, updated); sErr != nil {
				errs = append(errs, fmt.Errorf("persist remaining tc recovery record: %w", sErr))
			}
		}
		recoveryMu.Unlock()
	}

	if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("nft cleanup canceled: %w", err))
	} else if _, err := exec.LookPath("nft"); err != nil {
		if opts.RequireNFT {
			errs = append(errs, fmt.Errorf("nft binary unavailable while inet netpilot table may remain: %w", err))
		}
	} else {
		if out, err := runCleanupCmdCtx(ctx, "nft", "delete", "table", "inet", "netpilot"); err != nil {
			low := strings.ToLower(string(out) + err.Error())
			if !strings.Contains(low, "no such file") && !strings.Contains(low, "does not exist") {
				errs = append(errs, fmt.Errorf("nft delete table inet netpilot: %w (%s)", err, strings.TrimSpace(string(out))))
			}
		}
	}

	if err := ctx.Err(); err != nil {
		errs = append(errs, fmt.Errorf("iptables cleanup canceled: %w", err))
	} else if _, err := exec.LookPath("iptables"); err == nil {
		if out, err := runCleanupCmdCtx(ctx, "iptables", "-t", "nat", "-S", "PREROUTING"); err != nil {
			errs = append(errs, fmt.Errorf("iptables -t nat -S PREROUTING: %w (%s)", err, strings.TrimSpace(string(out))))
		} else {
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "-A PREROUTING ") && strings.Contains(line, `--comment "netpilot"`) {
					args := strings.Fields("-t nat -D " + strings.TrimPrefix(line, "-A "))
					for i := range args {
						args[i] = strings.Trim(args[i], `"`)
					}
					if dOut, dErr := runCleanupCmdCtx(ctx, "iptables", args...); dErr != nil {
						errs = append(errs, fmt.Errorf("iptables delete rule: %w (%s)", dErr, strings.TrimSpace(string(dOut))))
					}
				}
			}
		}
	}
	return errors.Join(errs...)
}
