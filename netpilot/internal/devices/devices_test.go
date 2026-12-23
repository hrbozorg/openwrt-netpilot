package devices

import (
	"strings"
	"testing"

	"netpilot/internal/db"
)

func TestIsRandomizedMACAndDetectModel(t *testing.T) {
	if !IsRandomizedMAC("02:aa:bb:cc:dd:ee") {
		t.Fatal("02:.. should be detected as randomized MAC")
	}
	if !IsRandomizedMAC("da:a1:19:11:22:33") {
		t.Fatal("da:.. should be detected as randomized MAC")
	}
	if IsRandomizedMAC("00:e0:4c:11:22:33") {
		t.Fatal("00:e0:4c should not be randomized MAC")
	}
	if got := DetectModel("02:11:22:33:44:55", "Ali-iPhone"); got != "Apple iPhone (Private MAC)" {
		t.Fatalf("DetectModel = %q", got)
	}
	if got := DetectModel("08:00:27:11:22:33", ""); got != "VirtualBox" {
		t.Fatalf("DetectModel OUI = %q", got)
	}
}

func TestParseAndMatchStaticIPAndRandomizedMAC(t *testing.T) {
	neigh := `
192.168.1.1 dev br-lan lladdr aa:bb:cc:00:00:01 REACHABLE
192.168.1.50 dev br-lan lladdr 02:11:22:33:44:99 REACHABLE
192.168.1.88 dev br-lan lladdr 0c:eb:cb:a4:00:00 STALE
192.168.1.99 dev br-lan FAILED
fe80::1 dev br-lan lladdr 00:11:22:33:44:55 STALE
`
	leases := `1796600000 0c:eb:cb:a4:00:00 192.168.1.88 * *`
	byMAC, byIP := ParseDHCPLeases(leases)
	hosts := MergeObservedHosts(ParseNeighborTable(neigh, []string{"br-lan"}, map[string]bool{"192.168.1.1": true}), byMAC, byIP)
	if len(hosts) != 2 {
		t.Fatalf("got %d hosts, want 2: %+v", len(hosts), hosts)
	}
	if !hosts[0].IsRandomizedMAC || !hosts[0].IsStaticIP {
		t.Fatalf("host[0] should be randomized MAC + static IP: %+v", hosts[0])
	}
	if hosts[1].IsStaticIP {
		t.Fatalf("host[1] had matching DHCP lease, should not be static IP: %+v", hosts[1])
	}

	rules := []db.Device{
		{ID: 1, Name: "Admin Static", IP: "192.168.1.50", MatchMode: "ip", Policy: "exempt"},
		{ID: 2, Name: "Ali Phone", MAC: "06:99:88:77:66:55", Hostname: "Ali-iPhone", MatchMode: "auto", Policy: "exempt"},
	}

	// Static IP matches despite MAC randomization
	m1 := MatchDevice(hosts[0], rules)
	if m1 == nil || m1.ID != 1 {
		t.Fatalf("expected static IP rule 1 match, got %+v", m1)
	}

	// Randomized MAC reconnecting with same hostname matches rule 2
	m2 := MatchDevice(ObservedHost{IP: "192.168.1.144", MAC: "ae:12:34:56:78:90", Hostname: "ali-iphone", IsRandomizedMAC: true}, rules)
	if m2 == nil || m2.ID != 2 {
		t.Fatalf("expected hostname match for randomized MAC, got %+v", m2)
	}

	// Same MAC having STALE old IP + REACHABLE new static IP prefers REACHABLE new IP
	neighSwitch := `
192.168.1.204 dev br-lan lladdr 02:aa:bb:cc:dd:ee STALE
192.168.1.222 dev br-lan lladdr 02:aa:bb:cc:dd:ee REACHABLE
`
	switched := ParseNeighborTable(neighSwitch, []string{"br-lan"}, nil)
	if len(switched) != 1 || switched[0].IP != "192.168.1.222" {
		t.Fatalf("expected REACHABLE IP 192.168.1.222 to beat STALE 204, got %+v", switched)
	}
}

func TestUCIDHCPStaticLeasesAndDUIDMatching(t *testing.T) {
	uciDHCP := `
dhcp.lan=dhcp
dhcp.@host[0]=host
dhcp.@host[0].name='office-mac'
dhcp.@host[0].mac='aa:bb:cc:dd:ee:01' 'aa:bb:cc:dd:ee:02'
dhcp.@host[0].ip='192.168.1.60'
dhcp.@host[0].leasetime='24h'
dhcp.@host[0].duid='000100012c9f112233445566'
dhcp.@host[0].hostid='::60'
dhcp.@host[0].tag='vip'
dhcp.@host[0].match_tag='lan_only'
`
	staticLeases := ParseUCIDHCPHosts(uciDHCP)
	if len(staticLeases) != 1 {
		t.Fatalf("expected 1 static lease, got %d (%+v)", len(staticLeases), staticLeases)
	}
	sl := staticLeases[0]
	if sl.Name != "office-mac" || sl.IP != "192.168.1.60" || sl.LeaseTime != "24h" || sl.HostID != "::60" || sl.Tag != "vip" || len(sl.MACs) != 2 {
		t.Fatalf("parsed static lease mismatch: %+v", sl)
	}
	if !DUIDsMatch(sl.DUID, "ff:01:02:03:04:00:01:00:01:2c:9f:11:22:33:44:55:66") {
		t.Fatal("RFC 4361 client-id should match stripped UCI DUID")
	}

	// Randomized MAC client sends RFC 4361 client-id in /tmp/dhcp.leases; must enrich DUID & match existing rule!
	leases := `1796600000 02:99:88:77:66:55 192.168.1.199 * ff:0a:0b:0c:0d:00:01:00:01:2c:9f:11:22:33:44:55:66`
	byMAC, byIP := ParseDHCPLeases(leases)
	hosts := MergeObservedWithStatic([]ObservedHost{{IP: "192.168.1.199", MAC: "02:99:88:77:66:55", Iface: "br-lan"}}, byMAC, byIP, staticLeases)
	if len(hosts) != 1 || hosts[0].Hostname != "office-mac" || hosts[0].SetTag != "vip" || hosts[0].DUID == "" {
		t.Fatalf("static lease enrichment by DUID failed: %+v", hosts)
	}

	rules := []db.Device{
		{ID: 10, Name: "Office Mac", DUID: "000100012c9f112233445566", MatchMode: "auto", Policy: "exempt"},
	}
	matched := MatchDevice(hosts[0], rules)
	if matched == nil || matched.ID != 10 {
		t.Fatalf("expected DUID match across randomized MAC and new IP, got %+v", matched)
	}
}

func TestUpsertedDHCPBatchSanitizesInjection(t *testing.T) {
	b := upsertedDHCPBatch(&db.Device{
		ID:       7,
		Hostname: "evil'\nset dhcp.lan.ignore='1\r\n",
		MAC:      "aa:bb:cc:dd:ee:ff\n",
		IP:       "192.168.1.99'\ndelete dhcp.lan",
		SetTag:   "vip'x\ny",
	})
	if strings.Contains(b, "set dhcp.lan.ignore") && strings.Contains(b, "\nset dhcp.lan.ignore") {
		t.Fatalf("newline injection leaked into uci batch:\n%s", b)
	}
	if strings.Contains(b, "\ndelete dhcp.lan") {
		t.Fatalf("newline command injection leaked into uci batch:\n%s", b)
	}
	if strings.Contains(b, "\r") {
		t.Fatalf("CR leaked into uci batch:\n%s", b)
	}
}
