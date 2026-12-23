package radius

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestStrictMessageAuthenticatorOnAuthAndCoA(t *testing.T) {
	const secret = "strict-secret"

	// 1. Mock Auth server returning Access-Accept WITHOUT Message-Authenticator.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			id := pkt[1]
			var reqAuth [16]byte
			copy(reqAuth[:], pkt[4:20])
			// Response WITHOUT Message-Authenticator!
			resp, _ := buildSignedPacket(CodeAccessAccept, id, reqAuth, nil, secret, true, false)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	strictCfg := ClientConfig{
		Server:   "127.0.0.1",
		AuthPort: port,
		Secret:   secret,
		Timeout:  time.Second,
		Retries:  1,
	}
	if _, err := Authenticate(strictCfg, "alice", "pw", "192.168.1.5", ""); err == nil || !strings.Contains(err.Error(), "Message-Authenticator") {
		t.Fatalf("strict mode must reject Access-Accept without Message-Authenticator, got err=%v", err)
	}
	legacyCfg := strictCfg
	legacyCfg.AllowInsecureNoMsgAuth = true
	if rep, err := Authenticate(legacyCfg, "alice", "pw", "192.168.1.5", ""); err != nil || !rep.Accepted {
		t.Fatalf("explicit legacy opt-out should accept valid Response Authenticator, got rep=%+v err=%v", rep, err)
	}

	// 2. CoA listener in strict mode MUST reject packets missing Message-Authenticator.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := StartCoAServerWithConfig(ctx, CoAServerConfig{
		ListenAddr:     "127.0.0.1:0",
		Secret:         secret,
		AllowedClients: []string{"127.0.0.1"},
	}, CoAHandlers{
		OnCoAResult: func(req CoARequest) CoAResult {
			return CoAResult{OK: true}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	var zero [16]byte
	noMAPkt, _ := buildSignedPacket(CodeCoARequest, 7, zero, []rawAttr{{typ: attrUserName, val: []byte("alice")}}, secret, false, false)
	if _, err := sendUDP(srv.Addr(), noMAPkt, 300*time.Millisecond, 1); err == nil {
		t.Fatal("strict CoA server must drop packets without Message-Authenticator")
	}

	// 3. Unauthorized source IP allowlist drops packets even with valid secret & Message-Authenticator.
	srvDeny, err := StartCoAServerWithConfig(ctx, CoAServerConfig{
		ListenAddr:     "127.0.0.1:0",
		Secret:         secret,
		AllowedClients: []string{"192.0.2.10"},
	}, CoAHandlers{
		OnCoAResult: func(req CoARequest) CoAResult { return CoAResult{OK: true} },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvDeny.Close()
	if _, _, err := SendCoAPacket(srvDeny.Addr(), secret, CoARequest{Username: "alice", HasDown: true, DownloadKbps: 1000}, 300*time.Millisecond); err == nil {
		t.Fatal("CoA server must drop packets from disallowed source IP")
	}

	// 4. Conflicting duplicate identifier attributes return CoA-NAK with Error-Cause=404.
	conflictAttrs := []rawAttr{
		{typ: attrUserName, val: []byte("alice")},
		{typ: attrUserName, val: []byte("bob")},
	}
	cPkt, _ := buildSignedPacket(CodeCoARequest, 9, zero, conflictAttrs, secret, false, true)
	var reqAuth [16]byte
	copy(reqAuth[:], cPkt[4:20])
	resp, err := sendUDP(srv.Addr(), cPkt, time.Second, 1)
	if err != nil {
		t.Fatalf("conflict CoA send failed: %v", err)
	}
	rAttrs, err := verifyResponse(resp, 9, reqAuth, secret, true)
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != CodeCoANAK || extractErrorCause(rAttrs) != ErrCauseInvalidRequest {
		t.Fatalf("expected CoA-NAK Error-Cause=404, got code=%d cause=%d", resp[0], extractErrorCause(rAttrs))
	}
}

func TestAccountingOnOffAndNASIPStrict(t *testing.T) {
	const secret = "onoff-sec"
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	gotStatuses := make(chan uint32, 4)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := buf[:n]
			id := pkt[1]
			var reqAuth [16]byte
			copy(reqAuth[:], pkt[4:20])
			attrs, _ := decodeAttrs(pkt[20:])
			for _, a := range attrs {
				if a.typ == attrAcctStatusType && len(a.val) == 4 {
					gotStatuses <- binary.BigEndian.Uint32(a.val)
				}
			}
			resp, _ := buildSignedPacket(CodeAccountingResponse, id, reqAuth, nil, secret, true, false)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	cfg := ClientConfig{
		Server:   "127.0.0.1",
		AcctPort: port,
		Secret:   secret,
		NASID:    "edge-1",
		Timeout:  time.Second,
		Retries:  1,
	}
	if err := SendAccountingEvent(cfg, AccountingEvent{StatusType: "Accounting-On", EventTime: time.Now().Unix()}); err != nil {
		t.Fatalf("Accounting-On failed: %v", err)
	}
	if err := SendAccountingEvent(cfg, AccountingEvent{StatusType: "Accounting-Off", TermCause: CauseAdminReset, EventTime: time.Now().Unix()}); err != nil {
		t.Fatalf("Accounting-Off failed: %v", err)
	}
	if s1 := <-gotStatuses; s1 != acctStatusOn {
		t.Fatalf("expected status 7 (Accounting-On), got %d", s1)
	}
	if s2 := <-gotStatuses; s2 != acctStatusOff {
		t.Fatalf("expected status 8 (Accounting-Off), got %d", s2)
	}

	// Explicit invalid NAS-IP is rejected.
	if _, err := ResolveNASIPv4Strict("203.0.113.5", 1813, "not-an-ip"); err == nil {
		t.Fatal("expected error for invalid radius_nas_ip override")
	}
	// Explicit valid NAS-IP works for remote server.
	if ip, err := ResolveNASIPv4Strict("203.0.113.5", 1813, "192.0.2.1"); err != nil || ip.String() != "192.0.2.1" {
		t.Fatalf("unexpected explicit NAS-IP: %v %v", ip, err)
	}
}

func makeCoATestVSA(vid uint32, subType byte, subVal []byte) rawAttr {
	b := make([]byte, 4+2+len(subVal))
	binary.BigEndian.PutUint32(b[:4], vid)
	b[4] = subType
	b[5] = byte(2 + len(subVal))
	copy(b[6:], subVal)
	return rawAttr{typ: attrVendorSpecific, val: b}
}

func TestCoAParserRejectsConflictingAndMalformedPolicyAttrs(t *testing.T) {
	cases := []struct {
		name  string
		attrs []rawAttr
		want  string
	}{
		{
			name: "conflicting Session-Timeout",
			attrs: []rawAttr{
				uint32Attr(attrSessionTimeout, 60),
				uint32Attr(attrSessionTimeout, 120),
			},
			want: "conflicting Session-Timeout",
		},
		{
			name: "invalid Session-Timeout length",
			attrs: []rawAttr{
				{typ: attrSessionTimeout, val: []byte{0, 1}},
			},
			want: "invalid Session-Timeout length",
		},
		{
			name: "invalid Idle-Timeout length",
			attrs: []rawAttr{
				{typ: attrIdleTimeout, val: []byte{0}},
			},
			want: "invalid Idle-Timeout length",
		},
		{
			name: "conflicting WISPr max down",
			attrs: []rawAttr{
				makeCoATestVSA(vendorWISPr, wisprMaxDown, func() []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, 1000000); return b }()),
				makeCoATestVSA(vendorWISPr, wisprMaxDown, func() []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, 2000000); return b }()),
			},
			want: "conflicting WISPr-Bandwidth-Max-Down",
		},
		{
			name: "malformed short VSA",
			attrs: []rawAttr{
				{typ: attrVendorSpecific, val: []byte{0, 0, 0, 1}},
			},
			want: "malformed Vendor-Specific",
		},
		{
			name: "truncated VSA sub-attribute",
			attrs: []rawAttr{
				{typ: attrVendorSpecific, val: []byte{0, 0, 0, 1, 7, 10, 1, 2}},
			},
			want: "invalid Vendor-Specific sub-attribute length",
		},
		{
			name: "invalid Mikrotik-Rate-Limit",
			attrs: []rawAttr{
				makeCoATestVSA(vendorMikroTik, mikrotikRateLimit, []byte("not-a-rate")),
			},
			want: "invalid Mikrotik-Rate-Limit",
		},
		{
			name: "conflicting ChilliSpot and Mikrotik quota",
			attrs: []rawAttr{
				makeCoATestVSA(vendorChilliSpot, chilliMaxTotalOctets, func() []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, 1000); return b }()),
				makeCoATestVSA(vendorMikroTik, mikrotikTotalLimit, func() []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, 2000); return b }()),
			},
			want: "conflicting ChilliSpot and Mikrotik quota",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := parseCoARequest(tc.attrs)
			if !strings.Contains(req.ConflictError, tc.want) {
				t.Fatalf("expected ConflictError containing %q, got %q", tc.want, req.ConflictError)
			}
		})
	}

	// Valid unlimited Mikrotik-Rate-Limit "0/0" and identical duplicate Session-Timeout must succeed.
	okReq := parseCoARequest([]rawAttr{
		uint32Attr(attrSessionTimeout, 300),
		uint32Attr(attrSessionTimeout, 300),
		makeCoATestVSA(vendorMikroTik, mikrotikRateLimit, []byte("0/0")),
	})
	if okReq.ConflictError != "" || !okReq.HasSessionTimeout || okReq.SessionTimeoutSec != 300 || !okReq.HasDown || !okReq.HasUp || okReq.DownloadKbps != 0 || okReq.UploadKbps != 0 {
		t.Fatalf("unexpected valid CoA parse result: %+v", okReq)
	}
}
