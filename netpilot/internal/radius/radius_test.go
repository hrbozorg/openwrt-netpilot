package radius

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckConflictsFromFiles(t *testing.T) {
	dir := t.TempDir()
	sqmPath := filepath.Join(dir, "sqm")
	upnpPath := filepath.Join(dir, "upnpd")

	_ = os.WriteFile(sqmPath, []byte("config queue 'lan'\n\toption enabled '0'\n\toption interface 'br-lan'\n"), 0644)
	_ = os.WriteFile(upnpPath, []byte("config upnpd 'config'\n\toption enabled '0'\n"), 0644)
	if got := CheckConflictsFromFiles(sqmPath, upnpPath); len(got) != 0 {
		t.Fatalf("expected no conflicts when disabled, got %+v", got)
	}

	_ = os.WriteFile(sqmPath, []byte(`
config queue 'off'
	option enabled '0'
	option interface 'eth0'
config queue 'lan'
	option enabled '1'
	option interface 'br-lan'
`), 0644)
	_ = os.WriteFile(upnpPath, []byte("config upnpd 'config'\n\toption enabled '1'\n"), 0644)
	got := CheckConflictsFromFiles(sqmPath, upnpPath)
	if len(got) != 2 {
		t.Fatalf("expected 2 conflicts, got %+v", got)
	}
	if got[0].Service != "SQM" || !got[0].Active || !strings.Contains(got[0].Detail, "br-lan") || strings.Contains(got[0].Detail, "eth0") {
		t.Fatalf("unexpected SQM conflict: %+v", got[0])
	}
	if got[1].Service != "UPnP" || !got[1].Active {
		t.Fatalf("unexpected UPnP conflict: %+v", got[1])
	}
}

func TestCheckDependenciesMarksServerOptional(t *testing.T) {
	deps := CheckDependencies()
	seenBridge := false
	for _, d := range deps {
		if d.Name == "netpilot-radius-bridge" {
			seenBridge = true
			if !d.Optional {
				t.Fatal("netpilot-radius-bridge must be marked optional")
			}
		}
		if strings.HasPrefix(d.Name, "freeradius3") && !d.Optional {
			t.Fatalf("%s must be marked optional in Core", d.Name)
		}
	}
	if !seenBridge {
		t.Fatal("expected netpilot-radius-bridge in dependency probes")
	}
}
