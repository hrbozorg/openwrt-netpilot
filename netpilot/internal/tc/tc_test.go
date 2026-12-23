package tc

import (
	"strings"
	"testing"
)

func TestIPToClassIDNoSubnetCollision(t *testing.T) {
	a := ipToClassID("192.168.1.50")
	b := ipToClassID("192.168.2.50")
	if a == b {
		t.Fatalf("distinct subnets collided on classID %d", a)
	}
	if a == 0x999 || b == 0x999 || a < 2 || b < 2 {
		t.Fatalf("invalid classID assigned: a=%x b=%x", a, b)
	}
}

func TestLineMatchesIPNoPrefixCollision(t *testing.T) {
	line20 := `ip saddr 192.168.1.20 fib daddr type != local drop comment "np_blk_192.168.1.20" # handle 14`
	line2 := `ip saddr 192.168.1.2 fib daddr type != local drop comment "np_blk_192.168.1.2" # handle 15`
	if lineMatchesIP(line20, "192.168.1.2") {
		t.Fatalf("192.168.1.2 falsely matched rule for 192.168.1.20")
	}
	if lineMatchesIP(line2, "192.168.1.20") {
		t.Fatalf("192.168.1.20 falsely matched rule for 192.168.1.2")
	}
	if !lineMatchesIP(line2, "192.168.1.2") || !lineMatchesIP(line20, "192.168.1.20") {
		t.Fatalf("exact IP rule should match")
	}
}

func TestLocalTrafficPolicyDefaultsAndHelpers(t *testing.T) {
	def := DefaultLocalTrafficPolicy()
	if def.BlockLANAfterQuota || def.CountLANTraffic || def.LimitLANTraffic || !def.AllowSambaAfterQuota || !def.AllowNFSAfterQuota {
		t.Fatalf("unexpected DefaultLocalTrafficPolicy: %+v", def)
	}
	v4, v6 := DiscoverLocalSubnets(nil, []string{"192.168.2.5/24", "10.10.0.1", "invalid", "fd00::1/64"})
	if len(v4) != 2 || v4[0] != "10.10.0.1/32" || v4[1] != "192.168.2.0/24" {
		t.Fatalf("unexpected v4 subnets: %v", v4)
	}
	if len(v6) < 2 {
		t.Fatalf("expected fd00::/64 and fe80::/10 in v6 subnets: %v", v6)
	}
	ports := ParseValidPorts("1080, 1070, bad, 99999, 1080")
	if len(ports) != 2 || ports[0] != "1070" || ports[1] != "1080" {
		t.Fatalf("unexpected valid ports: %v", ports)
	}
}

func TestShouldDeleteTCQdiscSignatures(t *testing.T) {
	if !ShouldDeleteRootHTB("class htb 1:999 root prio 0 rate 1Gbit ceil 1Gbit burst 1375b cburst 1375b\n") {
		t.Fatal("expected NetPilot 1:999 HTB class to match")
	}
	if ShouldDeleteRootHTB("class cake 1:1 root\n") {
		t.Fatal("unrelated CAKE qdisc must not match")
	}
	if !ShouldDeleteIngress("filter parent ffff: protocol ip pref 10 u32 fh 800::800 order 2048 key ht 800 bkt 0 flowid :1 match 000001bd/0000ffff at 20") {
		t.Fatal("expected NetPilot ingress Samba bypass filter to match")
	}
	if ShouldDeleteIngress("filter parent ffff: protocol all pref 1 matchall action mirred") {
		t.Fatal("unrelated SQM ingress filter must not match")
	}
}

func TestCalcNftRateLimit(t *testing.T) {
	bps, burst := CalcNftRateLimit(15)
	if bps != 1875 || burst != 3000 {
		t.Fatalf("15 kbps = (%d, %d), want (1875, 3000)", bps, burst)
	}
	bps, burst = CalcNftRateLimit(10)
	if bps != 1250 || burst != 3000 {
		t.Fatalf("10 kbps = (%d, %d), want (1250, 3000)", bps, burst)
	}
	bps, burst = CalcNftRateLimit(2048)
	if bps != 256000 || burst != 64000 {
		t.Fatalf("2048 kbps = (%d, %d), want (256000, 64000)", bps, burst)
	}
	bps, burst = CalcNftRateLimit(10000)
	if bps != 1250000 || burst != 262144 {
		t.Fatalf("10000 kbps = (%d, %d), want (1250000, 262144)", bps, burst)
	}
	bps, _ = CalcNftRateLimit(0)
	if bps != 125 {
		t.Fatalf("0 kbps fallback = %d, want 125", bps)
	}
}

func TestParseAccountingChain(t *testing.T) {
	dlOut := `table inet netpilot {
	chain accounting_dl {
		type filter hook postrouting priority 150; policy accept;
		fib saddr type local return comment "np_loc_local" # handle 3
		ip daddr 192.168.1.10 counter packets 42 bytes 123456 comment "np_dl_192.168.1.10" # handle 7
		ip daddr 192.168.1.100 counter packets 5 bytes 9876543210 comment "np_dl_192.168.1.100" # handle 8
	}
}`
	dl := ParseAccountingChain(dlOut, true)
	if dl["192.168.1.10"] != 123456 {
		t.Fatalf("dl[192.168.1.10] = %d, want 123456", dl["192.168.1.10"])
	}
	if dl["192.168.1.100"] != 9876543210 {
		t.Fatalf("dl[192.168.1.100] = %d, want 9876543210", dl["192.168.1.100"])
	}
	if dl["192.168.1.1"] != 0 {
		t.Fatalf("unexpected match for 192.168.1.1: %d", dl["192.168.1.1"])
	}

	ulOut := `ip saddr 192.168.1.10 counter packets 9 bytes 65432 comment "np_ul_192.168.1.10" # handle 9`
	ul := ParseAccountingChain(ulOut, false)
	if ul["192.168.1.10"] != 65432 {
		t.Fatalf("ul[192.168.1.10] = %d, want 65432", ul["192.168.1.10"])
	}
	if len(ParseAccountingChain(dlOut, false)) != 0 {
		t.Fatalf("ul parser must not match np_dl_ rules")
	}
}

func TestBuildNftLimitArgsAndTCBypassPrefs(t *testing.T) {
	noLAN := strings.Join(buildNftLimitArgs("up_limit", "saddr", "daddr", "192.168.1.50", 128000, 32000, false, "np_uplim_192.168.1.50_128000"), " ")
	if !strings.Contains(noLAN, "ip daddr != @local_nets") {
		t.Fatalf("default limitLAN=false must exclude @local_nets: %s", noLAN)
	}
	withLAN := strings.Join(buildNftLimitArgs("down_limit", "daddr", "saddr", "192.168.1.50", 128000, 32000, true, "np_dnlim_192.168.1.50_128000"), " ")
	if strings.Contains(withLAN, "@local_nets") {
		t.Fatalf("limitLAN=true must not exclude @local_nets: %s", withLAN)
	}
	if !strings.Contains(withLAN, "fib saddr type != local") {
		t.Fatalf("router local services must remain unthrottled: %s", withLAN)
	}

	tcOut := `filter parent 1: protocol ip pref 10 u32 fh 800::800
filter parent 1: protocol ip pref 20 u32 fh 801::800
filter parent 1: protocol ip pref 21 u32 fh 802::800
filter parent 1: protocol ip pref 150 u32 fh 803::800`
	prefs := ExtractTCBypassPrefs(tcOut, tcLANBypassMinPrio, tcLANBypassMaxPrio)
	if len(prefs) != 2 || prefs[0] != "20" || prefs[1] != "21" {
		t.Fatalf("ExtractTCBypassPrefs = %v, want [20 21]", prefs)
	}
}
