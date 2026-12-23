package db

import (
	"path/filepath"
	"testing"
)

func TestUserAndGuestOutgoingFields(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	u := &User{
		Username:       "alice",
		Password:       "pw123",
		IP:             "192.168.1.50",
		DownloadKbps:   2048,
		UploadKbps:     1024,
		TrafficLimitMB: 500,
		OutgoingIface:  "wg0",
		KillSwitch:     true,
		Enabled:        true,
	}
	if err := store.CreateUser(u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	got, err := store.GetUserByID(u.ID)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got.OutgoingIface != "wg0" || !got.KillSwitch {
		t.Fatalf("got outgoing=%q killSwitch=%v, want wg0 / true", got.OutgoingIface, got.KillSwitch)
	}

	g := &GuestConfig{
		Enabled:        true,
		UploadKbps:     512,
		DownloadKbps:   1024,
		TrafficLimitMB: 100,
		ExpireType:     "day",
		ExpireValue:    1,
		OutgoingIface:  "tun0",
		KillSwitch:     true,
	}
	if err := store.UpdateGuestConfig(g); err != nil {
		t.Fatalf("UpdateGuestConfig: %v", err)
	}
	gotG, err := store.GetGuestConfig()
	if err != nil {
		t.Fatalf("GetGuestConfig: %v", err)
	}
	if gotG.OutgoingIface != "tun0" || !gotG.KillSwitch {
		t.Fatalf("got guest outgoing=%q killSwitch=%v, want tun0 / true", gotG.OutgoingIface, gotG.KillSwitch)
	}
}

func TestGlobalConfigAndDevicePeriods(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	g := &GlobalConfig{
		Enabled:        true,
		UploadKbps:     1024,
		DownloadKbps:   4096,
		TrafficLimitMB: 1500,
		Period:         "week",
		OutgoingIface:  "wg0",
		KillSwitch:     true,
	}
	if err := store.UpdateGlobalConfig(g); err != nil {
		t.Fatalf("UpdateGlobalConfig: %v", err)
	}
	gotG, err := store.GetGlobalConfig()
	if err != nil {
		t.Fatalf("GetGlobalConfig: %v", err)
	}
	if gotG.Period != "week" || gotG.PeriodResetAt == "" || gotG.DownloadKbps != 4096 || gotG.OutgoingIface != "wg0" || !gotG.KillSwitch {
		t.Fatalf("unexpected GlobalConfig: %+v", gotG)
	}

	d := &Device{
		Name:            "Ali iPhone",
		MAC:             "02:aa:bb:cc:dd:ee",
		IP:              "192.168.1.50",
		Hostname:        "Ali-iPhone",
		Model:           "Apple iPhone (Private MAC)",
		IsRandomizedMAC: true,
		IsStaticIP:      true,
		MatchMode:       "auto",
		Policy:          "exempt",
		Period:          "hour",
		Enabled:         true,
	}
	if err := store.CreateDevice(d); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	list, err := store.ListDevices()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListDevices = %d, err=%v", len(list), err)
	}
	if list[0].Policy != "exempt" || !list[0].IsRandomizedMAC || !list[0].IsStaticIP {
		t.Fatalf("unexpected device row: %+v", list[0])
	}
	if err := store.ResetDeviceUsage(d.ID, gotG.PeriodResetAt); err != nil {
		t.Fatalf("ResetDeviceUsage: %v", err)
	}
}
