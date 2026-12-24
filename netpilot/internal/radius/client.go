package radius

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// RADIUS packet codes (RFC 2865 / 2866 / 5176).
const (
	CodeAccessRequest      byte = 1
	CodeAccessAccept       byte = 2
	CodeAccessReject       byte = 3
	CodeAccountingRequest  byte = 4
	CodeAccountingResponse byte = 5
	CodeAccessChallenge    byte = 11
	CodeDisconnectRequest  byte = 40
	CodeDisconnectACK      byte = 41
	CodeDisconnectNAK      byte = 42
	CodeCoARequest         byte = 43
	CodeCoAACK             byte = 44
	CodeCoANAK             byte = 45
)

// Standard RADIUS attribute types.
const (
	attrUserName             byte = 1
	attrUserPassword         byte = 2
	attrNASIPAddress         byte = 4
	attrFramedIPAddress      byte = 8
	attrFilterID             byte = 11
	attrReplyMessage         byte = 18
	attrState                byte = 24
	attrVendorSpecific       byte = 26
	attrSessionTimeout       byte = 27
	attrIdleTimeout          byte = 28
	attrCallingStationID     byte = 31
	attrNASIdentifier        byte = 32
	attrAcctStatusType       byte = 40
	attrAcctDelayTime        byte = 41
	attrAcctInputOctets      byte = 42
	attrAcctOutputOctets     byte = 43
	attrAcctSessionID        byte = 44
	attrAcctSessionTime      byte = 46
	attrAcctTerminateCause   byte = 49
	attrAcctInputGigawords   byte = 52
	attrAcctOutputGigawords  byte = 53
	attrEventTimestamp       byte = 55
	attrMessageAuthenticator byte = 80
	attrAcctInterimInterval  byte = 85
	attrErrorCause           byte = 101
)

// Vendor IDs & VSAs.
const (
	vendorWISPr      uint32 = 14122
	vendorChilliSpot uint32 = 14559
	vendorMikroTik   uint32 = 14988

	wisprMaxUp   byte = 7
	wisprMaxDown byte = 8

	chilliMaxInputOctets    byte = 1
	chilliMaxOutputOctets   byte = 2
	chilliMaxTotalOctets    byte = 3
	chilliMaxTotalGigawords byte = 10
	mikrotikRateLimit       byte = 8
	mikrotikTotalLimit      byte = 17
	mikrotikTotalLimitGiga  byte = 18
)

// RFC 2866 Acct-Status-Type values.
const (
	acctStatusStart   uint32 = 1
	acctStatusStop    uint32 = 2
	acctStatusInterim uint32 = 3
	acctStatusOn      uint32 = 7
	acctStatusOff     uint32 = 8
)

// RFC 2866 Acct-Terminate-Cause values.
const (
	CauseUserRequest    uint32 = 1
	CauseLostCarrier    uint32 = 2
	CauseIdleTimeout    uint32 = 4
	CauseSessionTimeout uint32 = 5
	CauseAdminReset     uint32 = 6
	CauseNASReboot      uint32 = 7
	CauseNASRequest     uint32 = 10
)

// ClientConfig configures the pure-Go RADIUS client (works with any FreeRADIUS backend:
// files, MySQL/MariaDB, PostgreSQL, SQLite, LDAP, Active Directory, etc.).
// By default (zero value), AllowInsecureNoMsgAuth is false, enforcing strict Message-Authenticator
// verification on Access-Accept/Reject/Challenge and CoA/Disconnect responses (BlastRADIUS hardening).
type ClientConfig struct {
	Server                 string
	AcctServer             string // Optional separate accounting server; defaults to Server.
	Secret                 string
	NASID                  string
	NASIP                  string // Explicit NAS-IP-Address IPv4; auto-detected via outbound socket when empty.
	AuthPort               int
	AcctPort               int
	Timeout                time.Duration
	Retries                int
	AllowInsecureNoMsgAuth bool // Explicit legacy opt-out for servers not sending Message-Authenticator.
}

func (c *ClientConfig) normalize() {
	c.Server = strings.TrimSpace(c.Server)
	if c.Server == "" {
		c.Server = "127.0.0.1"
	}
	c.AcctServer = strings.TrimSpace(c.AcctServer)
	c.Secret = sanitizeRadiusSecret(c.Secret)
	c.NASID = strings.TrimSpace(c.NASID)
	if c.NASID == "" {
		c.NASID = "netpilot"
	}
	c.NASIP = strings.TrimSpace(c.NASIP)
	if c.AuthPort <= 0 {
		c.AuthPort = 1812
	}
	if c.AcctPort <= 0 {
		c.AcctPort = 1813
	}
	if c.Timeout <= 0 {
		c.Timeout = 2 * time.Second
	}
	if c.Retries <= 0 {
		c.Retries = 2
	}
}

// EffectiveAcctServer returns the accounting server host (AcctServer if set, otherwise Server).
func (c ClientConfig) EffectiveAcctServer() string {
	if s := strings.TrimSpace(c.AcctServer); s != "" {
		return s
	}
	if s := strings.TrimSpace(c.Server); s != "" {
		return s
	}
	return "127.0.0.1"
}

// TotalBytesFromGigawords computes the exact 64-bit byte total: Gigawords * 4294967296 + Octets.
func TotalBytesFromGigawords(octets, gigawords uint32) uint64 {
	return uint64(gigawords)*4294967296 + uint64(octets)
}

// AuthReply holds parsed authorization/policy attributes returned by a RADIUS server.
type AuthReply struct {
	Accepted           bool   `json:"accepted"`
	Challenge          bool   `json:"challenge"`
	ReplyMessage       string `json:"reply_message,omitempty"`
	DownloadKbps       int    `json:"download_kbps,omitempty"`
	UploadKbps         int    `json:"upload_kbps,omitempty"`
	TrafficLimitBytes  int64  `json:"traffic_limit_bytes,omitempty"` // 64-bit bytes (supports >4 GiB via Gigawords)
	SessionTimeoutSec  int    `json:"session_timeout_sec,omitempty"`
	IdleTimeoutSec     int    `json:"idle_timeout_sec,omitempty"`
	InterimIntervalSec int    `json:"interim_interval_sec,omitempty"`
	FilterID           string `json:"filter_id,omitempty"`
	State              []byte `json:"-"` // RFC 2865 Access-Challenge State (server-side only)
}

type rawAttr struct {
	typ byte
	val []byte
}

func encodeAttrs(attrs []rawAttr) ([]byte, error) {
	var out []byte
	for _, a := range attrs {
		if len(a.val) > 253 {
			return nil, fmt.Errorf("radius attribute %d too long (%d bytes)", a.typ, len(a.val))
		}
		out = append(out, a.typ, byte(len(a.val)+2))
		out = append(out, a.val...)
	}
	return out, nil
}

func decodeAttrs(data []byte) ([]rawAttr, error) {
	var out []rawAttr
	for i := 0; i < len(data); {
		if i+2 > len(data) {
			return nil, errors.New("truncated radius attribute header")
		}
		typ := data[i]
		ln := int(data[i+1])
		if ln < 2 || i+ln > len(data) {
			return nil, fmt.Errorf("invalid radius attribute length %d", ln)
		}
		val := make([]byte, ln-2)
		copy(val, data[i+2:i+ln])
		out = append(out, rawAttr{typ: typ, val: val})
		i += ln
	}
	return out, nil
}

func uint32Attr(typ byte, v uint32) rawAttr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return rawAttr{typ: typ, val: b[:]}
}

func encodeUserPassword(password, secret string, reqAuth [16]byte) []byte {
	pw := []byte(password)
	blocks := (len(pw) + 15) / 16
	if blocks == 0 {
		blocks = 1
	}
	padded := make([]byte, blocks*16)
	copy(padded, pw)
	out := make([]byte, len(padded))
	prev := reqAuth[:]
	for i := 0; i < blocks; i++ {
		h := md5.New()
		h.Write([]byte(secret))
		h.Write(prev)
		digest := h.Sum(nil)
		off := i * 16
		for j := 0; j < 16; j++ {
			out[off+j] = padded[off+j] ^ digest[j]
		}
		prev = out[off : off+16]
	}
	return out
}

func computeMessageAuthenticator(pkt []byte, secret string) [16]byte {
	var out [16]byte
	mac := hmac.New(md5.New, []byte(secret))
	mac.Write(pkt)
	copy(out[:], mac.Sum(nil))
	return out
}

func computeRequestAuth(code, id byte, attrBytes []byte, secret string) [16]byte {
	totalLen := 20 + len(attrBytes)
	buf := make([]byte, totalLen)
	buf[0] = code
	buf[1] = id
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[20:], attrBytes)
	h := md5.New()
	h.Write(buf)
	h.Write([]byte(secret))
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildSignedPacket(code, id byte, reqAuth [16]byte, attrs []rawAttr, secret string, isResponse, includeMsgAuth bool) ([]byte, error) {
	msgAuthIdx := -1
	if includeMsgAuth {
		msgAuthIdx = len(attrs)
		attrs = append(attrs, rawAttr{typ: attrMessageAuthenticator, val: make([]byte, 16)})
	}
	attrBytes, err := encodeAttrs(attrs)
	if err != nil {
		return nil, err
	}
	totalLen := 20 + len(attrBytes)
	pkt := make([]byte, totalLen)
	pkt[0] = code
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	if isResponse || code == CodeAccessRequest {
		copy(pkt[4:20], reqAuth[:])
	}
	copy(pkt[20:], attrBytes)

	if includeMsgAuth && msgAuthIdx >= 0 {
		pos := 20
		for i := 0; i < msgAuthIdx; i++ {
			pos += 2 + len(attrs[i].val)
		}
		ma := computeMessageAuthenticator(pkt, secret)
		copy(pkt[pos+2:pos+18], ma[:])
	}
	if isResponse || code == CodeAccountingRequest || code == CodeDisconnectRequest || code == CodeCoARequest {
		h := md5.New()
		h.Write(pkt)
		h.Write([]byte(secret))
		copy(pkt[4:20], h.Sum(nil))
	}
	return pkt, nil
}

func verifyResponse(resp []byte, expectedID byte, reqAuth [16]byte, secret string, requireMsgAuth bool) ([]rawAttr, error) {
	if len(resp) < 20 {
		return nil, errors.New("short radius response")
	}
	ln := int(binary.BigEndian.Uint16(resp[2:4]))
	if ln < 20 || ln > len(resp) {
		return nil, errors.New("invalid radius response length")
	}
	resp = resp[:ln]
	if resp[1] != expectedID {
		return nil, fmt.Errorf("radius response id mismatch: got %d want %d", resp[1], expectedID)
	}

	// Verify Response Authenticator (RFC 2865 / 2866 / 5176).
	check := make([]byte, len(resp))
	copy(check, resp)
	copy(check[4:20], reqAuth[:])
	h := md5.New()
	h.Write(check)
	h.Write([]byte(secret))
	if !hmac.Equal(resp[4:20], h.Sum(nil)) {
		return nil, errors.New("invalid radius response authenticator (wrong secret?)")
	}

	attrs, err := decodeAttrs(resp[20:])
	if err != nil {
		return nil, err
	}

	// Verify Message-Authenticator when present; reject missing when strict enforcement is enabled.
	hasMsgAuth := false
	pos := 20
	for _, a := range attrs {
		if a.typ == attrMessageAuthenticator {
			if len(a.val) != 16 {
				return nil, errors.New("invalid Message-Authenticator length")
			}
			hasMsgAuth = true
			maCheck := make([]byte, len(resp))
			copy(maCheck, resp)
			copy(maCheck[4:20], reqAuth[:])
			for j := 0; j < 16; j++ {
				maCheck[pos+2+j] = 0
			}
			expected := computeMessageAuthenticator(maCheck, secret)
			if !hmac.Equal(a.val, expected[:]) {
				return nil, errors.New("invalid Message-Authenticator HMAC")
			}
		}
		pos += 2 + len(a.val)
	}
	if requireMsgAuth && !hasMsgAuth {
		return nil, errors.New("missing Message-Authenticator in radius response (strict mode)")
	}
	return attrs, nil
}

func sendUDP(addr string, pkt []byte, timeout time.Duration, retries int) ([]byte, error) {
	return sendUDPContext(context.Background(), addr, pkt, timeout, retries)
}

// sendUDPContext sends pkt over UDP within both a shared ctx deadline (covering DNS lookup
// and ALL attempts combined) and a per-attempt timeout cap. maxAttempts is always >= 1.
func sendUDPContext(ctx context.Context, addr string, pkt []byte, perAttemptTimeout time.Duration, maxAttempts int) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if perAttemptTimeout <= 0 {
		perAttemptTimeout = 2 * time.Second
	}
	dialCtx := ctx
	var dialCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		dialCtx, dialCancel = context.WithTimeout(ctx, perAttemptTimeout)
		defer dialCancel()
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	ctxDeadline, hasCtxDeadline := ctx.Deadline()
	buf := make([]byte, 4096)
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr == nil {
				lastErr = err
			}
			break
		}
		dl := time.Now().Add(perAttemptTimeout)
		if hasCtxDeadline && ctxDeadline.Before(dl) {
			dl = ctxDeadline
		}
		if !time.Now().Before(dl) {
			if lastErr == nil {
				lastErr = context.DeadlineExceeded
			}
			break
		}
		_ = conn.SetDeadline(dl)
		if _, err := conn.Write(pkt); err != nil {
			lastErr = err
			continue
		}
		n, err := conn.Read(buf)
		if err != nil {
			lastErr = err
			continue
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("radius timeout")
	}
	return nil, lastErr
}

// ParseMikrotikRateLimit parses MikroTik-Rate-Limit strings like "2M/4M" or "1024k/2048k" (rx/tx -> up/down Kbps).
func ParseMikrotikRateLimit(s string) (upKbps int, downKbps int) {
	token := strings.Fields(strings.TrimSpace(s))
	if len(token) == 0 {
		return 0, 0
	}
	parts := strings.SplitN(token[0], "/", 2)
	if len(parts) != 2 {
		return 0, 0
	}
	return parseRateKbps(parts[0]), parseRateKbps(parts[1])
}

func parseRateKbps(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	mult := 1.0 / 1000.0
	low := strings.ToLower(raw)
	switch {
	case strings.HasSuffix(low, "k"):
		mult = 1
		raw = raw[:len(raw)-1]
	case strings.HasSuffix(low, "m"):
		mult = 1000
		raw = raw[:len(raw)-1]
	case strings.HasSuffix(low, "g"):
		mult = 1000000
		raw = raw[:len(raw)-1]
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v <= 0 {
		return 0
	}
	n := int(v * mult)
	if n == 0 && v > 0 {
		return 1
	}
	return n
}

func parseAuthReply(code byte, attrs []rawAttr) AuthReply {
	rep := AuthReply{
		Accepted:  code == CodeAccessAccept,
		Challenge: code == CodeAccessChallenge,
	}
	var chilliOctets, chilliGiga uint32
	var mtOctets, mtGiga uint32
	var hasChilli, hasMT bool
	for _, a := range attrs {
		switch a.typ {
		case attrReplyMessage:
			if rep.ReplyMessage == "" {
				rep.ReplyMessage = strings.TrimSpace(string(a.val))
			} else {
				rep.ReplyMessage += " " + strings.TrimSpace(string(a.val))
			}
		case attrState:
			if len(a.val) > 0 {
				cp := make([]byte, len(a.val))
				copy(cp, a.val)
				rep.State = cp
			}
		case attrFilterID:
			rep.FilterID = strings.TrimSpace(string(a.val))
		case attrSessionTimeout:
			if len(a.val) == 4 {
				rep.SessionTimeoutSec = int(binary.BigEndian.Uint32(a.val))
			}
		case attrIdleTimeout:
			if len(a.val) == 4 {
				rep.IdleTimeoutSec = int(binary.BigEndian.Uint32(a.val))
			}
		case attrAcctInterimInterval:
			if len(a.val) == 4 {
				rep.InterimIntervalSec = int(binary.BigEndian.Uint32(a.val))
			}
		case attrVendorSpecific:
			if len(a.val) < 6 {
				continue
			}
			vid := binary.BigEndian.Uint32(a.val[:4])
			sub := a.val[4:]
			for i := 0; i+2 <= len(sub); {
				vt := sub[i]
				vl := int(sub[i+1])
				if vl < 2 || i+vl > len(sub) {
					break
				}
				vval := sub[i+2 : i+vl]
				i += vl
				switch vid {
				case vendorWISPr:
					if len(vval) == 4 {
						bps := int(binary.BigEndian.Uint32(vval))
						if vt == wisprMaxDown && bps > 0 {
							rep.DownloadKbps = (bps + 999) / 1000
						} else if vt == wisprMaxUp && bps > 0 {
							rep.UploadKbps = (bps + 999) / 1000
						}
					}
				case vendorChilliSpot:
					if len(vval) == 4 {
						v := binary.BigEndian.Uint32(vval)
						if vt == chilliMaxTotalOctets {
							chilliOctets = v
							hasChilli = true
						} else if vt == chilliMaxTotalGigawords {
							chilliGiga = v
							hasChilli = true
						}
					}
				case vendorMikroTik:
					if vt == mikrotikRateLimit {
						up, down := ParseMikrotikRateLimit(string(vval))
						if up > 0 {
							rep.UploadKbps = up
						}
						if down > 0 {
							rep.DownloadKbps = down
						}
					} else if len(vval) == 4 {
						v := binary.BigEndian.Uint32(vval)
						if vt == mikrotikTotalLimit {
							mtOctets = v
							hasMT = true
						} else if vt == mikrotikTotalLimitGiga {
							mtGiga = v
							hasMT = true
						}
					}
				}
			}
		}
	}
	if rep.Accepted {
		if hasChilli {
			rep.TrafficLimitBytes = int64(TotalBytesFromGigawords(chilliOctets, chilliGiga))
		} else if hasMT {
			rep.TrafficLimitBytes = int64(TotalBytesFromGigawords(mtOctets, mtGiga))
		}
	} else {
		rep.DownloadKbps = 0
		rep.UploadKbps = 0
		rep.SessionTimeoutSec = 0
		rep.IdleTimeoutSec = 0
		rep.InterimIntervalSec = 0
		rep.FilterID = ""
	}
	return rep
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// ResolveNASIPv4Strict returns the configured IPv4 NAS-IP-Address, or the local outbound IPv4
// chosen for the target RADIUS server. It returns 127.0.0.1 ONLY for loopback servers; for remote
// servers with no valid IPv4 identity it returns an error instead of misreporting 127.0.0.1.
func ResolveNASIPv4Strict(server string, port int, override string) (net.IP, error) {
	return ResolveNASIPv4StrictContext(context.Background(), server, port, override)
}

// ResolveNASIPv4StrictContext is the deadline/cancellation-aware form of ResolveNASIPv4Strict.
func ResolveNASIPv4StrictContext(ctx context.Context, server string, port int, override string) (net.IP, error) {
	ov := strings.TrimSpace(override)
	if ov != "" {
		ip4 := net.ParseIP(ov).To4()
		if ip4 == nil {
			return nil, fmt.Errorf("invalid radius_nas_ip %q (must be IPv4)", ov)
		}
		return ip4, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var dialer net.Dialer
	if conn, err := dialer.DialContext(dialCtx, "udp", net.JoinHostPort(server, strconv.Itoa(port))); err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			if ip4 := ua.IP.To4(); ip4 != nil {
				if ip4.IsLoopback() && !isLoopbackHost(server) {
					return nil, fmt.Errorf("resolved loopback NAS-IP %s for remote RADIUS server %s; set radius_nas_ip explicitly", ip4, server)
				}
				return ip4, nil
			}
		}
	}
	if isLoopbackHost(server) {
		return net.IPv4(127, 0, 0, 1).To4(), nil
	}
	return nil, fmt.Errorf("cannot determine IPv4 NAS-IP-Address for remote RADIUS server %s; configure radius_nas_ip explicitly", server)
}

// EffectiveNASIP resolves the NAS-IP-Address string for the auth or accounting server.
func (c ClientConfig) EffectiveNASIP(forAcct bool) (string, error) {
	cfg := c
	cfg.normalize()
	srv, port := cfg.Server, cfg.AuthPort
	if forAcct {
		srv, port = cfg.EffectiveAcctServer(), cfg.AcctPort
	}
	ip, err := ResolveNASIPv4Strict(srv, port, cfg.NASIP)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// Authenticate sends a standards-compliant RFC 2865 Access-Request (PAP + Message-Authenticator)
// and enforces strict Response Authenticator + Message-Authenticator verification by default.
func Authenticate(cfg ClientConfig, username, password, ip, mac string) (AuthReply, error) {
	return AuthenticateWithState(cfg, username, password, ip, mac, nil)
}

// AuthenticateWithState sends an Access-Request including an optional RFC 2865 State attribute
// when answering an Access-Challenge (e.g. OTP / 2FA).
func AuthenticateWithState(cfg ClientConfig, username, password, ip, mac string, state []byte) (AuthReply, error) {
	cfg.normalize()
	if cfg.Secret == "" {
		return AuthReply{}, errors.New("radius shared secret is required")
	}
	nasIP, err := ResolveNASIPv4Strict(cfg.Server, cfg.AuthPort, cfg.NASIP)
	if err != nil {
		return AuthReply{}, err
	}
	var idBuf [1]byte
	_, _ = rand.Read(idBuf[:])
	var reqAuth [16]byte
	if _, err := rand.Read(reqAuth[:]); err != nil {
		return AuthReply{}, err
	}
	attrs := []rawAttr{
		{typ: attrUserName, val: []byte(username)},
		{typ: attrUserPassword, val: encodeUserPassword(password, cfg.Secret, reqAuth)},
		{typ: attrNASIPAddress, val: nasIP},
		{typ: attrNASIdentifier, val: []byte(cfg.NASID)},
	}
	if len(state) > 0 {
		attrs = append(attrs, rawAttr{typ: attrState, val: state})
	}
	if ipV4 := net.ParseIP(strings.TrimSpace(ip)).To4(); ipV4 != nil {
		attrs = append(attrs, rawAttr{typ: attrFramedIPAddress, val: ipV4})
	}
	if strings.TrimSpace(mac) != "" {
		attrs = append(attrs, rawAttr{typ: attrCallingStationID, val: []byte(strings.ToUpper(strings.TrimSpace(mac)))})
	}
	pkt, err := buildSignedPacket(CodeAccessRequest, idBuf[0], reqAuth, attrs, cfg.Secret, false, true)
	if err != nil {
		return AuthReply{}, err
	}
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(cfg.AuthPort))
	resp, err := sendUDP(addr, pkt, cfg.Timeout, cfg.Retries)
	if err != nil {
		return AuthReply{}, err
	}
	rAttrs, err := verifyResponse(resp, idBuf[0], reqAuth, cfg.Secret, !cfg.AllowInsecureNoMsgAuth)
	if err != nil {
		return AuthReply{}, err
	}
	code := resp[0]
	if code != CodeAccessAccept && code != CodeAccessReject && code != CodeAccessChallenge {
		return AuthReply{}, fmt.Errorf("unexpected radius response code %d", code)
	}
	return parseAuthReply(code, rAttrs), nil
}

// SendAccountingPacket sends a pure-Go RFC 2866 Accounting-Request over UDP.
func SendAccountingPacket(cfg ClientConfig, statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int) error {
	return SendAccountingPacketWithCause(cfg, statusType, username, sessionID, ip, mac, bytesIn, bytesOut, sessionTimeSec, 0)
}

// SendAccountingPacketWithCause sends an RFC 2866 Accounting-Request including optional Acct-Terminate-Cause on Stop.
func SendAccountingPacketWithCause(cfg ClientConfig, statusType, username, sessionID, ip, mac string, bytesIn, bytesOut int64, sessionTimeSec int, termCause uint32) error {
	return SendAccountingEvent(cfg, AccountingEvent{
		StatusType:     statusType,
		Username:       username,
		SessionID:      sessionID,
		IP:             ip,
		MAC:            mac,
		NASID:          cfg.NASID,
		NASIP:          cfg.NASIP,
		BytesIn:        bytesIn,
		BytesOut:       bytesOut,
		SessionTimeSec: sessionTimeSec,
		TermCause:      termCause,
		EventTime:      time.Now().UTC().Unix(),
	})
}

// SendAccountingEvent sends a single RFC 2866 Accounting-Request (Start, Interim-Update, Stop,
// Accounting-On, or Accounting-Off) and validates the Accounting-Response Authenticator.
func SendAccountingEvent(cfg ClientConfig, ev AccountingEvent) error {
	return sendAccountingEventCtx(context.Background(), cfg, ev, 0)
}

// SendAccountingEventContext sends an RFC 2866 Accounting-Request bounded by ctx across
// NAS-IP resolution, DNS lookup, and all UDP attempts. When singleAttempt is true,
// strictly one UDP attempt is performed (never rewritten to default retries by normalize()).
func SendAccountingEventContext(ctx context.Context, cfg ClientConfig, ev AccountingEvent, singleAttempt bool) error {
	maxAttempts := 0
	if singleAttempt {
		maxAttempts = 1
	}
	return sendAccountingEventCtx(ctx, cfg, ev, maxAttempts)
}

func sendAccountingEventCtx(ctx context.Context, cfg ClientConfig, ev AccountingEvent, maxAttemptsOverride int) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg.normalize()
	if cfg.Secret == "" {
		return errors.New("radius shared secret is required")
	}
	acctServer := cfg.EffectiveAcctServer()
	nasID := strings.TrimSpace(ev.NASID)
	if nasID == "" {
		nasID = cfg.NASID
	}
	nasIPOverride := strings.TrimSpace(ev.NASIP)
	if nasIPOverride == "" {
		nasIPOverride = cfg.NASIP
	}
	nasIP, err := ResolveNASIPv4StrictContext(ctx, acctServer, cfg.AcctPort, nasIPOverride)
	if err != nil {
		return err
	}

	var status uint32
	switch ev.StatusType {
	case "Start":
		status = acctStatusStart
	case "Stop":
		status = acctStatusStop
	case "Accounting-On", "On":
		status = acctStatusOn
	case "Accounting-Off", "Off":
		status = acctStatusOff
	case "Interim-Update", "Interim":
		status = acctStatusInterim
	default:
		return fmt.Errorf("unsupported accounting status type %q", ev.StatusType)
	}
	if status != acctStatusOn && status != acctStatusOff && strings.TrimSpace(ev.SessionID) == "" {
		return errors.New("Acct-Session-Id is required for session accounting events")
	}

	var idBuf [1]byte
	_, _ = rand.Read(idBuf[:])
	attrs := []rawAttr{
		uint32Attr(attrAcctStatusType, status),
		{typ: attrNASIPAddress, val: nasIP},
		{typ: attrNASIdentifier, val: []byte(nasID)},
	}
	if status == acctStatusOn || status == acctStatusOff {
		if ev.TermCause > 0 {
			attrs = append(attrs, uint32Attr(attrAcctTerminateCause, ev.TermCause))
		}
	} else {
		attrs = append(attrs,
			rawAttr{typ: attrUserName, val: []byte(ev.Username)},
			rawAttr{typ: attrAcctSessionID, val: []byte(ev.SessionID)},
		)
		if ipV4 := net.ParseIP(strings.TrimSpace(ev.IP)).To4(); ipV4 != nil {
			attrs = append(attrs, rawAttr{typ: attrFramedIPAddress, val: ipV4})
		}
		if strings.TrimSpace(ev.MAC) != "" {
			attrs = append(attrs, rawAttr{typ: attrCallingStationID, val: []byte(strings.ToUpper(strings.TrimSpace(ev.MAC)))})
		}
		if status != acctStatusStart {
			// From NAS perspective (RFC 2866):
			//   Acct-Input-Octets/Gigawords  = bytes received from client (client upload / bytesOut)
			//   Acct-Output-Octets/Gigawords = bytes transmitted to client (client download / bytesIn)
			bytesOut := ev.BytesOut
			bytesIn := ev.BytesIn
			if bytesOut < 0 {
				bytesOut = 0
			}
			if bytesIn < 0 {
				bytesIn = 0
			}
			attrs = append(attrs,
				uint32Attr(attrAcctInputOctets, uint32(bytesOut)),
				uint32Attr(attrAcctOutputOctets, uint32(bytesIn)),
			)
			if gIn := uint32(uint64(bytesOut) >> 32); gIn > 0 {
				attrs = append(attrs, uint32Attr(attrAcctInputGigawords, gIn))
			}
			if gOut := uint32(uint64(bytesIn) >> 32); gOut > 0 {
				attrs = append(attrs, uint32Attr(attrAcctOutputGigawords, gOut))
			}
			if ev.SessionTimeSec >= 0 {
				attrs = append(attrs, uint32Attr(attrAcctSessionTime, uint32(ev.SessionTimeSec)))
			}
			if status == acctStatusStop && ev.TermCause > 0 {
				attrs = append(attrs, uint32Attr(attrAcctTerminateCause, ev.TermCause))
			}
		}
	}
	if ev.EventTime > 0 {
		attrs = append(attrs, uint32Attr(attrEventTimestamp, uint32(ev.EventTime)))
		if delay := time.Now().UTC().Unix() - ev.EventTime; delay > 0 {
			attrs = append(attrs, uint32Attr(attrAcctDelayTime, uint32(delay)))
		}
	}

	var zero [16]byte
	pkt, err := buildSignedPacket(CodeAccountingRequest, idBuf[0], zero, attrs, cfg.Secret, false, false)
	if err != nil {
		return err
	}
	var reqAuth [16]byte
	copy(reqAuth[:], pkt[4:20])
	addr := net.JoinHostPort(acctServer, strconv.Itoa(cfg.AcctPort))
	attempts := cfg.Retries
	if maxAttemptsOverride > 0 {
		attempts = maxAttemptsOverride
	}
	resp, err := sendUDPContext(ctx, addr, pkt, cfg.Timeout, attempts)
	if err != nil {
		return err
	}
	// RFC 2866 Accounting-Response uses MD5 Response Authenticator (Message-Authenticator is not mandated by RFC 2866).
	if _, err := verifyResponse(resp, idBuf[0], reqAuth, cfg.Secret, false); err != nil {
		return err
	}
	if resp[0] != CodeAccountingResponse {
		return fmt.Errorf("unexpected accounting response code %d", resp[0])
	}
	return nil
}

// SendDisconnectPacket sends a pure-Go RFC 3576/5176 Disconnect-Request over UDP.
func SendDisconnectPacket(addr, secret, username, sessionID, ip, mac string, timeout time.Duration) (bool, string, error) {
	return SendDisconnectPacketWithOpts(addr, secret, username, sessionID, ip, mac, timeout, false)
}

// SendDisconnectPacketWithOpts sends a Disconnect-Request with explicit legacy Message-Authenticator opt-out.
func SendDisconnectPacketWithOpts(addr, secret, username, sessionID, ip, mac string, timeout time.Duration, allowNoMsgAuth bool) (bool, string, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	var idBuf [1]byte
	_, _ = rand.Read(idBuf[:])
	var attrs []rawAttr
	if username != "" {
		attrs = append(attrs, rawAttr{typ: attrUserName, val: []byte(username)})
	}
	if sessionID != "" {
		attrs = append(attrs, rawAttr{typ: attrAcctSessionID, val: []byte(sessionID)})
	}
	if ipV4 := net.ParseIP(strings.TrimSpace(ip)).To4(); ipV4 != nil {
		attrs = append(attrs, rawAttr{typ: attrFramedIPAddress, val: ipV4})
	}
	if mac != "" {
		attrs = append(attrs, rawAttr{typ: attrCallingStationID, val: []byte(strings.ToUpper(strings.TrimSpace(mac)))})
	}
	var zero [16]byte
	pkt, err := buildSignedPacket(CodeDisconnectRequest, idBuf[0], zero, attrs, secret, false, true)
	if err != nil {
		return false, "", err
	}
	var reqAuth [16]byte
	copy(reqAuth[:], pkt[4:20])
	resp, err := sendUDP(addr, pkt, timeout, 2)
	if err != nil {
		return false, "", err
	}
	rAttrs, err := verifyResponse(resp, idBuf[0], reqAuth, secret, !allowNoMsgAuth)
	if err != nil {
		return false, "", err
	}
	rep := parseAuthReply(resp[0], rAttrs)
	errCause := extractErrorCause(rAttrs)
	switch resp[0] {
	case CodeDisconnectACK:
		return true, "Disconnect-ACK", nil
	case CodeDisconnectNAK:
		msg := "Disconnect-NAK"
		if errCause > 0 {
			msg += fmt.Sprintf(" (Error-Cause=%d)", errCause)
		}
		if rep.ReplyMessage != "" {
			msg += ": " + rep.ReplyMessage
		}
		return false, msg, nil
	default:
		return false, fmt.Sprintf("unexpected disconnect code %d", resp[0]), fmt.Errorf("unexpected code %d", resp[0])
	}
}

func extractErrorCause(attrs []rawAttr) uint32 {
	for _, a := range attrs {
		if a.typ == attrErrorCause && len(a.val) == 4 {
			return binary.BigEndian.Uint32(a.val)
		}
	}
	return 0
}

func makeVSABytes(vendorID uint32, vType byte, vVal []byte) rawAttr {
	var b []byte
	var vh [4]byte
	binary.BigEndian.PutUint32(vh[:], vendorID)
	b = append(b, vh[:]...)
	b = append(b, vType, byte(len(vVal)+2))
	b = append(b, vVal...)
	return rawAttr{typ: attrVendorSpecific, val: b}
}

func makeVSAUint32Attr(vendorID uint32, vType byte, v uint32) rawAttr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return makeVSABytes(vendorID, vType, b[:])
}

// SendCoAPacket sends a signed RFC 5176 CoA-Request over pure-Go UDP to update speed/quota/timeouts live.
func SendCoAPacket(addr, secret string, req CoARequest, timeout time.Duration) (bool, string, error) {
	return SendCoAPacketWithOpts(addr, secret, req, timeout, false)
}

// SendCoAPacketWithOpts sends a signed RFC 5176 CoA-Request with explicit legacy Message-Authenticator opt-out.
func SendCoAPacketWithOpts(addr, secret string, req CoARequest, timeout time.Duration, allowNoMsgAuth bool) (bool, string, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	var idBuf [1]byte
	_, _ = rand.Read(idBuf[:])
	var attrs []rawAttr
	if req.NASID != "" {
		attrs = append(attrs, rawAttr{typ: attrNASIdentifier, val: []byte(req.NASID)})
	}
	if req.NASIP != "" {
		if nip := net.ParseIP(strings.TrimSpace(req.NASIP)).To4(); nip != nil {
			attrs = append(attrs, rawAttr{typ: attrNASIPAddress, val: nip})
		}
	}
	if req.Username != "" {
		attrs = append(attrs, rawAttr{typ: attrUserName, val: []byte(req.Username)})
	}
	if req.SessionID != "" {
		attrs = append(attrs, rawAttr{typ: attrAcctSessionID, val: []byte(req.SessionID)})
	}
	if ipV4 := net.ParseIP(strings.TrimSpace(req.IP)).To4(); ipV4 != nil {
		attrs = append(attrs, rawAttr{typ: attrFramedIPAddress, val: ipV4})
	}
	if req.MAC != "" {
		attrs = append(attrs, rawAttr{typ: attrCallingStationID, val: []byte(strings.ToUpper(strings.TrimSpace(req.MAC)))})
	}
	if req.HasDown {
		down := req.DownloadKbps
		if down < 0 {
			down = 0
		}
		attrs = append(attrs, makeVSAUint32Attr(vendorWISPr, wisprMaxDown, uint32(down*1000)))
	}
	if req.HasUp {
		up := req.UploadKbps
		if up < 0 {
			up = 0
		}
		attrs = append(attrs, makeVSAUint32Attr(vendorWISPr, wisprMaxUp, uint32(up*1000)))
	}
	if req.HasLimit {
		lim := req.TrafficLimitBytes
		if lim < 0 {
			lim = 0
		}
		total := uint64(lim)
		attrs = append(attrs,
			makeVSAUint32Attr(vendorChilliSpot, chilliMaxTotalOctets, uint32(total)),
			makeVSAUint32Attr(vendorChilliSpot, chilliMaxTotalGigawords, uint32(total>>32)),
		)
	}
	if req.HasSessionTimeout {
		st := req.SessionTimeoutSec
		if st < 0 {
			st = 0
		}
		attrs = append(attrs, uint32Attr(attrSessionTimeout, uint32(st)))
	}
	if req.HasIdleTimeout {
		it := req.IdleTimeoutSec
		if it < 0 {
			it = 0
		}
		attrs = append(attrs, uint32Attr(attrIdleTimeout, uint32(it)))
	}
	var zero [16]byte
	pkt, err := buildSignedPacket(CodeCoARequest, idBuf[0], zero, attrs, secret, false, true)
	if err != nil {
		return false, "", err
	}
	var reqAuth [16]byte
	copy(reqAuth[:], pkt[4:20])
	resp, err := sendUDP(addr, pkt, timeout, 2)
	if err != nil {
		return false, "", err
	}
	rAttrs, err := verifyResponse(resp, idBuf[0], reqAuth, secret, !allowNoMsgAuth)
	if err != nil {
		return false, "", err
	}
	rep := parseAuthReply(resp[0], rAttrs)
	errCause := extractErrorCause(rAttrs)
	switch resp[0] {
	case CodeCoAACK:
		return true, "CoA-ACK", nil
	case CodeCoANAK:
		msg := "CoA-NAK"
		if errCause > 0 {
			msg += fmt.Sprintf(" (Error-Cause=%d)", errCause)
		}
		if rep.ReplyMessage != "" {
			msg += ": " + rep.ReplyMessage
		}
		return false, msg, nil
	default:
		return false, fmt.Sprintf("unexpected coa code %d", resp[0]), fmt.Errorf("unexpected code %d", resp[0])
	}
}
