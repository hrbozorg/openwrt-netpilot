package db

import (
	"path/filepath"
	"testing"
)

func TestJSONStorePersistenceUniquenessAndFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netpilot.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Default 3 starter profiles must be seeded
	profs, err := s.ListProfiles()
	if err != nil || len(profs) != 3 {
		t.Fatalf("expected 3 seeded profiles, got %d err=%v", len(profs), err)
	}

	// Create user + duplicate rejection
	u := &User{Username: "ali", Password: "pw1", Enabled: true, DownloadKbps: 2048, TrafficLimitMB: 1000}
	if err := s.CreateUser(u); err != nil || u.ID != 1 {
		t.Fatalf("CreateUser: %+v err=%v", u, err)
	}
	if err := s.CreateUser(&User{Username: "ali", Password: "pw2"}); err == nil {
		t.Fatal("expected duplicate username error")
	}

	// Session with RADIUS metadata + debounced traffic flush on Close
	sess, err := s.UpsertSessionMeta(Session{
		Username:          "ali",
		MAC:               "aa:bb:cc:dd:ee:01",
		IP:                "192.168.1.50",
		AuthSource:        "radius",
		DownloadKbps:      4096,
		UploadKbps:        2048,
		TrafficLimitBytes: 5 * 1024 * 1024 * 1024, // 5 GiB (> 32-bit max)
	})
	if err != nil || sess.ID != 1 {
		t.Fatalf("UpsertSessionMeta: %+v err=%v", sess, err)
	}
	if err := s.UpdateSessionTraffic(sess.ID, "ali", 2*1024*1024, 1*1024*1024, 0, 0); err != nil {
		t.Fatalf("UpdateSessionTraffic: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open and verify everything persisted cleanly
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer s2.Close()

	gotU, err := s2.GetUserByUsername("ali")
	if err != nil || gotU.TrafficUsedMB != 3 {
		t.Fatalf("expected persisted TrafficUsedMB=3, got %+v err=%v", gotU, err)
	}
	gotS, err := s2.GetActiveSessionByClient("192.168.1.50", "")
	if err != nil || gotS.TrafficLimitBytes != 5*1024*1024*1024 || gotS.AuthSource != "radius" {
		t.Fatalf("expected persisted RADIUS session metadata, got %+v err=%v", gotS, err)
	}

	// Devices ordering: non-global overrides precede global
	_ = s2.CreateDevice(&Device{Name: "g1", Policy: "global"})
	_ = s2.CreateDevice(&Device{Name: "e1", Policy: "exempt"})
	devs, _ := s2.ListDevices()
	if len(devs) != 2 || devs[0].Name != "e1" {
		t.Fatalf("expected exempt device before global, got %+v", devs)
	}

	// Voucher uniqueness is case-insensitive
	if err := s2.CreateVoucher(&Voucher{Code: "np-aaaa-bbbb"}); err != nil {
		t.Fatalf("CreateVoucher: %v", err)
	}
	if err := s2.CreateVoucher(&Voucher{Code: "NP-AAAA-BBBB"}); err == nil {
		t.Fatal("expected duplicate voucher code error")
	}
}
