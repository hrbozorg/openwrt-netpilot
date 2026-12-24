package pbr

import "testing"

func TestClassifyAndNormalizeProto(t *testing.T) {
	uciMap := map[string]uciNetInfo{
		"wgvpn":  {Proto: "wireguard", Device: "wgvpn"},
		"wan":    {Proto: "dhcp", Device: "eth1"},
		"oc0":    {Proto: "openconnect", Device: "vpn-oc0"},
		"ovpn0":  {Proto: "openvpn", Device: "tun0"},
		"pppoe0": {Proto: "pppoe", Device: "pppoe-wan"},
	}

	cases := []struct {
		dev  string
		want string
	}{
		{"wg0", "wireguard"},
		{"tun0", "openvpn"},
		{"tap1", "openvpn"},
		{"vpn-corp", "openconnect"},
		{"ocserv0", "openconnect"},
		{"pppoe-wan", "ppp"},
		{"wgvpn", "wireguard"},
		{"eth1", "wan"},
		{"wwan0", "wan"},
	}
	for _, tc := range cases {
		if got := classifyDevice(tc.dev, uciMap); got != tc.want {
			t.Errorf("classifyDevice(%q) = %q, want %q", tc.dev, got, tc.want)
		}
	}
}

func TestSlotDeterministic(t *testing.T) {
	SetRecoveryFilePath(t.TempDir() + "/pbr-recovery.json")
	defer SetRecoveryFilePath("")
	mu.Lock()
	devSlots = map[string]int{}
	nextSlot = 1
	mu.Unlock()
	s1, err := slotForDevice("wg0")
	if err != nil {
		t.Fatal(err)
	}
	s2, err := slotForDevice("tun0")
	if err != nil {
		t.Fatal(err)
	}
	s1Again, err := slotForDevice("wg0")
	if err != nil {
		t.Fatal(err)
	}
	if s1 != s1Again {
		t.Fatalf("slotForDevice(wg0) changed: %d vs %d", s1, s1Again)
	}
	if s1 == s2 {
		t.Fatalf("distinct devices collided on slot %d", s1)
	}
}

func TestHasClientMarkRuleAndPolicyRule(t *testing.T) {
	if (markPrefix & 0x3f00) != 0 {
		t.Fatalf("markPrefix 0x%x overlaps mwan3 mmx_mask 0x3f00", markPrefix)
	}
	for slot := 1; slot <= 90; slot++ {
		if ((markPrefix + slot) & 0x3f00) != 0 {
			t.Fatalf("slot %d mark 0x%x overlaps mwan3 mmx_mask 0x3f00", slot, markPrefix+slot)
		}
	}

	chain := "\t\tip saddr 192.168.1.204 meta mark set meta mark & 0xff00 | 0x4e500001 comment \"np_pbr_192.168.1.204\"\n"
	if !hasClientMarkRule(chain, "192.168.1.204", "0x4e500001", "np_pbr_192.168.1.204") {
		t.Fatal("expected masked match for 192.168.1.204 mark rule")
	}
	canonChain := "\t\tip saddr 192.168.1.204 meta mark set meta mark & 0x4e50ff01 | 0x4e500001 comment \"np_pbr_192.168.1.204\"\n"
	if !hasClientMarkRule(canonChain, "192.168.1.204", "0x4e500001", "np_pbr_192.168.1.204") {
		t.Fatal("expected canonicalized nftables masked match (& 0x4e50ff01 | 0x4e500001)")
	}
	legacyChain := "\t\tip saddr 192.168.1.204 meta mark set 0x4e500001 comment \"np_pbr_192.168.1.204\"\n"
	if hasClientMarkRule(legacyChain, "192.168.1.204", "0x4e500001", "np_pbr_192.168.1.204") {
		t.Fatal("unmasked rule must not satisfy hasClientMarkRule")
	}
	if hasClientMarkRule(chain, "192.168.1.20", "0x4e500001", "np_pbr_192.168.1.20") {
		t.Fatal("192.168.1.20 falsely matched 192.168.1.204")
	}
	if hasClientMarkRule(chain, "192.168.1.204", "0x4e500002", "np_pbr_192.168.1.204") {
		t.Fatal("wrong fwmark matched")
	}

	rules := "0:\tfrom all lookup local\n201:\tfrom all fwmark 0x4e500001/0xffff00ff lookup 201\n202:\tfrom all fwmark 0x4e500002 lookup 202\n32766:\tfrom all lookup main\n"
	if !hasPolicyRule(rules, "0x4e500001", "201") {
		t.Fatal("expected masked policy rule match")
	}
	if hasPolicyRule(rules, "0x4e500002", "202") {
		t.Fatal("unmasked policy rule must not satisfy hasPolicyRule")
	}
	if hasPolicyRule(rules, "0x4e500002", "201") {
		t.Fatal("unexpected policy rule match on wrong fwmark")
	}
}

func TestParseNetPilotRulesAndFindChainsWithMarker(t *testing.T) {
	sample := `0:	from all lookup local
201:	from all fwmark 0x4e500001/0xffff00ff lookup 201
202:	from all fwmark 0x4e500102/0xffffffff lookup 202
203:	from all fwmark 0x4e500103 lookup 203
5210:	from all fwmark 0x80000/0xff0000 lookup main
9999:	from all fwmark 0x50005731 lookup 99
32766:	from all lookup main
`
	got := parseNetPilotRules(sample)
	if len(got) != 3 ||
		got[0].Fwmark != "0x4e500001/0xffff00ff" || got[0].Table != "201" ||
		got[1].Fwmark != "0x4e500102/0xffffffff" || got[1].Table != "202" ||
		got[2].Fwmark != "0x4e500103" || got[2].Table != "203" {
		t.Fatalf("unexpected NetPilot rules parsed: %+v", got)
	}

	tbl := `table inet passwall2 {
	chain mangle_prerouting {
		meta mark & 0xffff0000 == 0x4e500000 return comment "np_pbr_bypass_pw"
	}
	chain other {
		accept
	}
	chain dstnat {
		meta mark & 0xffff0000 == 0x4e500000 return comment "np_pbr_bypass_pw"
	}
}
`
	chains := findChainsWithMarker(tbl, `"np_pbr_bypass_pw"`)
	if len(chains) != 2 || chains[0] != "mangle_prerouting" || chains[1] != "dstnat" {
		t.Fatalf("unexpected chains with marker: %v", chains)
	}
}
