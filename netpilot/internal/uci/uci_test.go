package uci

import (
	"testing"
)

func TestParseUCIFileAndUCIShowDefaults(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Enabled || cfg.Mode != "quota_only" || !cfg.Guest.RequireApproval || cfg.Guest.AllowRegister || !cfg.Global.Enabled {
		t.Fatalf("unexpected defaults: enabled=%v mode=%s require_approval=%v allow_register=%v global_enabled=%v",
			cfg.Enabled, cfg.Mode, cfg.Guest.RequireApproval, cfg.Guest.AllowRegister, cfg.Global.Enabled)
	}

	sampleUCI := `
config netpilot 'main'
	option enabled '1'
	option mode 'hybrid'
	option listen ':8085'
	option tls_listen ':8443'
	list iface 'br-lan'
	list iface 'br-guest'
	option default_outgoing 'wg0'
	option default_kill_switch '1'

config guest 'guest'
	option enabled '1'
	option allow_register '1'
	option require_approval '0'
	option download_kbps '4096'
	option upload_kbps '2048'
	option traffic_limit_mb '1500'
	option outgoing_iface 'tun0'
	option kill_switch '1'

config global 'global'
	option enabled '1'
	option download_kbps '8192'
	option upload_kbps '4096'
	option traffic_limit_mb '10000'
	option period 'week'
	option outgoing_iface 'wan'
	option kill_switch '1'
`
	parseUCIFile(sampleUCI, &cfg)
	if cfg.Mode != "hybrid" || len(cfg.Ifaces) != 2 || cfg.Ifaces[1] != "br-guest" || cfg.DefaultOutgoing != "wg0" || !cfg.DefaultKillSwitch {
		t.Fatalf("unexpected main config after parseUCIFile: %+v", cfg)
	}
	if !cfg.Guest.AllowRegister || cfg.Guest.RequireApproval || cfg.Guest.DownloadKbps != 4096 || cfg.Guest.OutgoingIface != "tun0" || !cfg.Guest.KillSwitch {
		t.Fatalf("unexpected guest config after parseUCIFile: %+v", cfg.Guest)
	}
	if cfg.Global.Period != "week" || cfg.Global.DownloadKbps != 8192 || cfg.Global.OutgoingIface != "wan" || !cfg.Global.KillSwitch {
		t.Fatalf("unexpected global config after parseUCIFile: %+v", cfg.Global)
	}

	showCfg := DefaultConfig()
	parseUCIShow("netpilot.main.mode='captive_portal'\nnetpilot.main.iface='eth0 br-lan'\nnetpilot.guest.allow_register='1'\nnetpilot.guest.require_approval='1'\n", &showCfg)
	if showCfg.Mode != "captive_portal" || len(showCfg.Ifaces) != 2 || !showCfg.Guest.AllowRegister || !showCfg.Guest.RequireApproval {
		t.Fatalf("unexpected showCfg: %+v", showCfg)
	}
}

func TestSystemInfoAndListenAddrHelpers(t *testing.T) {
	show := `system.@system[0]=system
system.@system[0].hostname='GameLand'
system.@system[0].description='Cafe Game WiFi'
system.ntp=timeserver
system.ntp.server='0.openwrt.pool.ntp.org'
`
	info := ParseUCISystemShow(show)
	if info.Hostname != "GameLand" || info.Description != "Cafe Game WiFi" {
		t.Fatalf("ParseUCISystemShow mismatch: %+v", info)
	}

	file := `
config system
	option hostname 'CafeRouter'
	option description 'Lobby Guest Hotspot'
	option timezone 'UTC'

config timeserver 'ntp'
	list server '0.openwrt.pool.ntp.org'
`
	fInfo := ParseUCISystemFile(file)
	if fInfo.Hostname != "CafeRouter" || fInfo.Description != "Lobby Guest Hotspot" {
		t.Fatalf("ParseUCISystemFile mismatch: %+v", fInfo)
	}

	cases := []struct {
		in, fb, wantPort string
	}{
		{":8085", "8085", "8085"},
		{"0.0.0.0:9090", "8085", "9090"},
		{"[::]:9443", "8443", "9443"},
		{"9001", "8085", "9001"},
		{"", "8085", "8085"},
		{"bad:port", "8085", "8085"},
	}
	for _, tc := range cases {
		if got := ExtractPort(tc.in, tc.fb); got != tc.wantPort {
			t.Fatalf("ExtractPort(%q, %q) = %q, want %q", tc.in, tc.fb, got, tc.wantPort)
		}
	}

	if got, err := NormalizeListenAddr("9090"); err != nil || got != ":9090" {
		t.Fatalf("NormalizeListenAddr(9090) = %q, %v", got, err)
	}
	if got, err := NormalizeListenAddr("0.0.0.0:8090"); err != nil || got != "0.0.0.0:8090" {
		t.Fatalf("NormalizeListenAddr(0.0.0.0:8090) = %q, %v", got, err)
	}
	if _, err := NormalizeListenAddr(":99999"); err == nil {
		t.Fatalf("expected error for invalid port 99999")
	}
	if _, err := NormalizeListenAddr("notaport"); err == nil {
		t.Fatalf("expected error for invalid listen address")
	}
}

func TestFilterOption114PreservesUnrelatedOptions(t *testing.T) {
	kept, changed := filterOption114(
		[]string{"6,192.168.1.1", "114,https://other.example/cap", "114,http://192.168.1.1:8085/captive-api"},
		"",
		false,
	)
	if !changed {
		t.Fatal("expected removal of NetPilot Option 114 to report changed=true")
	}
	if len(kept) != 2 || kept[0] != "6,192.168.1.1" || kept[1] != "114,https://other.example/cap" {
		t.Fatalf("unexpected kept options after removal: %v", kept)
	}

	// Idempotent second removal
	kept2, changed2 := filterOption114(kept, "", false)
	if changed2 || len(kept2) != 2 {
		t.Fatalf("expected no change on second removal: changed=%v kept=%v", changed2, kept2)
	}

	// Enabling adds NetPilot URL without dropping unrelated options
	kept3, changed3 := filterOption114(kept, "http://192.168.1.1:8085/captive-api", true)
	if !changed3 || len(kept3) != 3 || kept3[2] != "114,http://192.168.1.1:8085/captive-api" {
		t.Fatalf("unexpected enable result: changed=%v kept=%v", changed3, kept3)
	}

	// Re-enabling identical URL is idempotent
	_, changed4 := filterOption114(kept3, "http://192.168.1.1:8085/captive-api", true)
	if changed4 {
		t.Fatal("expected no change when identical Option 114 is already set")
	}
}
