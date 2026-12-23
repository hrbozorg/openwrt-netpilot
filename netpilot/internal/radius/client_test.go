package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeVSA(vendorID uint32, vType byte, vVal []byte) rawAttr {
	var b []byte
	var vh [4]byte
	binary.BigEndian.PutUint32(vh[:], vendorID)
	b = append(b, vh[:]...)
	b = append(b, vType, byte(len(vVal)+2))
	b = append(b, vVal...)
	return rawAttr{typ: attrVendorSpecific, val: b}
}

func makeVSAUint32(vendorID uint32, vType byte, v uint32) rawAttr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return makeVSA(vendorID, vType, b[:])
}

func decodeUserPassword(enc []byte, secret string, reqAuth [16]byte) string {
	var out []byte
	prev := reqAuth[:]
	for i := 0; i < len(enc); i += 16 {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		d := h.Sum(nil)
		for j := 0; j < 16 && i+j < len(enc); j++ {
			out = append(out, enc[i+j]^d[j])
		}
		prev = enc[i : i+16]
	}
	return strings.TrimRight(string(out), "\x00")
}

func TestAuthenticateAndAccountingOverUDP(t *testing.T) {
	const secret = "test-radius-secret"
	var sawAcct int32
	var sawGigawords int32
	var sawCause uint32
	var sawNASIP int32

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
			code, id := pkt[0], pkt[1]
			var reqAuth [16]byte
			copy(reqAuth[:], pkt[4:20])
			attrs, err := decodeAttrs(pkt[20:])
			if err != nil {
				return
			}
			switch code {
			case CodeAccessRequest:
				var user, pass string
				hasMA := false
				pos := 20
				for _, a := range attrs {
					if a.typ == attrUserName {
						user = string(a.val)
					} else if a.typ == attrUserPassword {
						pass = decodeUserPassword(a.val, secret, reqAuth)
					} else if a.typ == attrMessageAuthenticator {
						maCheck := make([]byte, len(pkt))
						copy(maCheck, pkt)
						for j := 0; j < 16; j++ {
							maCheck[pos+2+j] = 0
						}
						exp := computeMessageAuthenticator(maCheck, secret)
						hasMA = hmac.Equal(a.val, exp[:])
					}
					pos += 2 + len(a.val)
				}
				if user == "sqluser" && pass == "mysqlpass" && hasMA {
					// Return 5 GiB limit via Gigawords + WISPr speed + Session/Idle timeout + Filter-Id
					total := uint64(5 * 1024 * 1024 * 1024)
					rAttrs := []rawAttr{
						makeVSAUint32(vendorWISPr, wisprMaxDown, 10000000),
						makeVSAUint32(vendorWISPr, wisprMaxUp, 4000000),
						makeVSAUint32(vendorChilliSpot, chilliMaxTotalOctets, uint32(total)),
						makeVSAUint32(vendorChilliSpot, chilliMaxTotalGigawords, uint32(total>>32)),
						uint32Attr(attrSessionTimeout, 3600),
						uint32Attr(attrIdleTimeout, 300),
						uint32Attr(attrAcctInterimInterval, 60),
						{typ: attrFilterID, val: []byte("wg0")},
					}
					resp, _ := buildSignedPacket(CodeAccessAccept, id, reqAuth, rAttrs, secret, true, true)
					_, _ = pc.WriteTo(resp, addr)
				} else {
					rAttrs := []rawAttr{{typ: attrReplyMessage, val: []byte("Bad password")}}
					resp, _ := buildSignedPacket(CodeAccessReject, id, reqAuth, rAttrs, secret, true, true)
					_, _ = pc.WriteTo(resp, addr)
				}
			case CodeAccountingRequest:
				atomic.AddInt32(&sawAcct, 1)
				for _, a := range attrs {
					if a.typ == attrAcctOutputGigawords && binary.BigEndian.Uint32(a.val) == 1 {
						atomic.StoreInt32(&sawGigawords, 1)
					}
					if a.typ == attrAcctTerminateCause && len(a.val) == 4 {
						atomic.StoreUint32(&sawCause, binary.BigEndian.Uint32(a.val))
					}
					if a.typ == attrNASIPAddress && len(a.val) == 4 {
						atomic.StoreInt32(&sawNASIP, 1)
					}
				}
				resp, _ := buildSignedPacket(CodeAccountingResponse, id, reqAuth, nil, secret, true, false)
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()

	cfg := ClientConfig{
		Server:   "127.0.0.1",
		AuthPort: port,
		AcctPort: port,
		Secret:   secret,
		NASID:    "test-nas",
		Timeout:  time.Second,
		Retries:  1,
	}

	// Accept test with 5 GiB Gigawords & policy attrs
	rep, err := Authenticate(cfg, "sqluser", "mysqlpass", "192.168.1.50", "aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatalf("Authenticate accept error: %v", err)
	}
	if !rep.Accepted || rep.DownloadKbps != 10000 || rep.UploadKbps != 4000 ||
		rep.TrafficLimitBytes != 5*1024*1024*1024 || rep.SessionTimeoutSec != 3600 ||
		rep.IdleTimeoutSec != 300 || rep.InterimIntervalSec != 60 || rep.FilterID != "wg0" {
		t.Fatalf("unexpected AuthReply: %+v", rep)
	}

	// Reject test (policy fields must be cleared on Access-Reject even if server sent reply attrs)
	rej, err := Authenticate(cfg, "sqluser", "wrong", "192.168.1.50", "aa:bb:cc:dd:ee:01")
	if err != nil || rej.Accepted || rej.ReplyMessage != "Bad password" || rej.DownloadKbps != 0 || rej.TrafficLimitBytes != 0 {
		t.Fatalf("unexpected reject: %+v err=%v", rej, err)
	}

	// Wrong secret rejected by authenticator check
	badCfg := cfg
	badCfg.Secret = "wrong-secret"
	if _, err := Authenticate(badCfg, "sqluser", "mysqlpass", "192.168.1.50", ""); err == nil {
		t.Fatal("expected authenticator error with wrong secret")
	}

	// Accounting test with >4 GiB download (Gigawords = 1) + Acct-Terminate-Cause
	if err := SendAccountingPacketWithCause(cfg, "Stop", "sqluser", "np-1", "192.168.1.50", "aa:bb:cc:dd:ee:01", 5*1024*1024*1024, 1024, 120, CauseAdminReset); err != nil {
		t.Fatalf("SendAccountingPacketWithCause: %v", err)
	}
	if atomic.LoadInt32(&sawAcct) != 1 || atomic.LoadInt32(&sawGigawords) != 1 || atomic.LoadUint32(&sawCause) != CauseAdminReset || atomic.LoadInt32(&sawNASIP) != 1 {
		t.Fatalf("expected acct=1 gigawords=1 cause=%d nas_ip=1, got %d/%d/%d/%d", CauseAdminReset, sawAcct, sawGigawords, sawCause, sawNASIP)
	}
}

func TestCoAServerDisconnectAndUpdate(t *testing.T) {
	const secret = "coa-secret"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var updatedDown atomic.Int64
	srv, err := StartCoAServer(ctx, "127.0.0.1:0", secret, CoAHandlers{
		OnDisconnect: func(req CoARequest) bool {
			return req.Username == "alice" || req.IP == "192.168.1.10"
		},
		OnCoA: func(req CoARequest) bool {
			if req.Username == "alice" && req.HasDown {
				updatedDown.Store(int64(req.DownloadKbps))
				return true
			}
			return false
		},
	})
	if err != nil {
		t.Fatalf("StartCoAServer: %v", err)
	}
	defer srv.Close()

	// Disconnect ACK
	ack, msg, err := SendDisconnectPacket(srv.Addr(), secret, "alice", "np-1", "192.168.1.10", "", time.Second)
	if err != nil || !ack || msg != "Disconnect-ACK" {
		t.Fatalf("expected Disconnect-ACK, got ack=%v msg=%q err=%v", ack, msg, err)
	}
	// Disconnect NAK for unknown user
	ack2, msg2, err := SendDisconnectPacket(srv.Addr(), secret, "nobody", "", "", "", time.Second)
	if err != nil || ack2 || !strings.Contains(msg2, "NAK") {
		t.Fatalf("expected Disconnect-NAK, got ack=%v msg=%q err=%v", ack2, msg2, err)
	}

	// Send CoA-Request with MikroTik-Rate-Limit 2M/8M
	attrs := []rawAttr{
		{typ: attrUserName, val: []byte("alice")},
		makeVSA(vendorMikroTik, mikrotikRateLimit, []byte("2M/8M")),
	}
	var zero [16]byte
	pkt, err := buildSignedPacket(CodeCoARequest, 42, zero, attrs, secret, false, true)
	if err != nil {
		t.Fatal(err)
	}
	var reqAuth [16]byte
	copy(reqAuth[:], pkt[4:20])
	resp, err := sendUDP(srv.Addr(), pkt, time.Second, 1)
	if err != nil {
		t.Fatalf("send CoA: %v", err)
	}
	if _, err := verifyResponse(resp, 42, reqAuth, secret, true); err != nil {
		t.Fatalf("verify CoA response: %v", err)
	}
	if resp[0] != CodeCoAACK || updatedDown.Load() != 8000 {
		t.Fatalf("expected CoA-ACK and down=8000, got code=%d down=%d", resp[0], updatedDown.Load())
	}
}

func TestParseMikrotikRateLimit(t *testing.T) {
	up, down := ParseMikrotikRateLimit("2M/8M 0/0 0/0 0/0")
	if up != 2000 || down != 8000 {
		t.Fatalf("got up=%d down=%d, want 2000/8000", up, down)
	}
	up2, down2 := ParseMikrotikRateLimit("512k/1024k")
	if up2 != 512 || down2 != 1024 {
		t.Fatalf("got up=%d down=%d, want 512/1024", up2, down2)
	}
}
