package radius

import (
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// RFC 5176 Error-Cause attribute (101) values.
const (
	ErrCauseUnsupportedAttr      uint32 = 401
	ErrCauseMissingAttr          uint32 = 402
	ErrCauseInvalidRequest       uint32 = 404
	ErrCauseUnsupportedService   uint32 = 405
	ErrCauseUnsupportedExtension uint32 = 406
	ErrCauseSessionNotFound      uint32 = 503
	ErrCauseSessionNotRemovable  uint32 = 504
	ErrCauseResourcesUnavailable uint32 = 506
)

// CoARequest represents a validated RFC 3576 / RFC 5176 Disconnect-Request or CoA-Request.
type CoARequest struct {
	Username          string
	SessionID         string
	IP                string
	MAC               string
	NASID             string
	NASIP             string
	HasDown           bool
	DownloadKbps      int
	HasUp             bool
	UploadKbps        int
	HasLimit          bool
	TrafficLimitBytes int64
	HasSessionTimeout bool
	SessionTimeoutSec int
	HasIdleTimeout    bool
	IdleTimeoutSec    int
	ConflictError     string // Non-empty when request carried conflicting duplicate identifier attributes.
}

// CoAResult communicates exact ACK/NAK outcome and RFC 5176 Error-Cause back to the sender.
type CoAResult struct {
	OK           bool
	ErrorCause   uint32
	ReplyMessage string
}

// CoAHandlers connects incoming CoA/Disconnect requests to NetPilot's session manager.
// Prefer OnDisconnectResult / OnCoAResult for explicit RFC 5176 Error-Cause reporting;
// OnDisconnect / OnCoA are retained for lightweight callers/tests.
type CoAHandlers struct {
	OnDisconnect       func(req CoARequest) bool
	OnCoA              func(req CoARequest) bool
	OnDisconnectResult func(req CoARequest) CoAResult
	OnCoAResult        func(req CoARequest) CoAResult
}

// CoAServerConfig configures security boundaries for the UDP CoA/Disconnect listener.
// Zero-value AllowInsecureNoMsgAuth is false (strict Message-Authenticator verification required).
type CoAServerConfig struct {
	ListenAddr             string
	Secret                 string
	AllowedClients         []string // Source IPs or CIDRs; empty defaults to loopback only (127.0.0.1/8, ::1/128).
	AllowInsecureNoMsgAuth bool     // Explicit legacy opt-out for clients omitting Message-Authenticator.
}

// DefaultCoAShutdownTimeout bounds how long Close waits for an in-flight CoA callback.
const DefaultCoAShutdownTimeout = 5 * time.Second

// CoAServer listens for RFC 3576/5176 Disconnect & CoA packets over UDP.
type CoAServer struct {
	conn      net.PacketConn
	addr      string
	stopCh    chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error
}

// Addr returns the bound UDP address (useful when binding port :0 in tests).
func (s *CoAServer) Addr() string {
	return s.addr
}

// Stop closes the UDP socket so no new CoA/Disconnect packets are accepted.
// It is idempotent and does NOT wait for an in-flight callback; call Wait or Shutdown
// before closing shared state such as the Store.
func (s *CoAServer) Stop() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
		if s.conn != nil {
			if err := s.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				s.closeErr = err
			}
		}
	})
	return s.closeErr
}

// Wait blocks until serve() (including any currently executing callback) has exited,
// or until timeout expires. If timeout <= 0, it waits indefinitely.
func (s *CoAServer) Wait(timeout time.Duration) error {
	if s == nil || s.done == nil {
		return nil
	}
	if timeout <= 0 {
		<-s.done
		return s.closeErr
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-s.done:
		return s.closeErr
	case <-timer.C:
		if s.closeErr != nil {
			return fmt.Errorf("CoA shutdown timed out after %s waiting for in-flight callback (socket close err: %v)", timeout, s.closeErr)
		}
		return fmt.Errorf("CoA shutdown timed out after %s waiting for in-flight callback", timeout)
	}
}

// Shutdown stops accepting new UDP requests and waits up to timeout for any active
// CoA/Disconnect callback to finish. It is safe to call repeatedly.
func (s *CoAServer) Shutdown(timeout time.Duration) error {
	if s == nil {
		return nil
	}
	stopErr := s.Stop()
	waitErr := s.Wait(timeout)
	if waitErr != nil {
		return waitErr
	}
	return stopErr
}

// Close stops the listener and waits up to DefaultCoAShutdownTimeout for any active
// callback to complete. Repeated calls are safe and idempotent.
func (s *CoAServer) Close() error {
	return s.Shutdown(DefaultCoAShutdownTimeout)
}

// StartCoAServer starts a strict pure-Go RFC 3576/5176 UDP listener allowing loopback sources only.
func StartCoAServer(ctx context.Context, listenAddr, secret string, h CoAHandlers) (*CoAServer, error) {
	return StartCoAServerWithConfig(ctx, CoAServerConfig{
		ListenAddr: listenAddr,
		Secret:     secret,
	}, h)
}

// StartCoAServerWithConfig starts the CoA/Disconnect UDP listener with explicit source allowlist
// and strict Message-Authenticator enforcement.
func StartCoAServerWithConfig(ctx context.Context, cfg CoAServerConfig, h CoAHandlers) (*CoAServer, error) {
	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		return nil, nil
	}
	nets := parseAllowedClients(cfg.AllowedClients)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	srv := &CoAServer{
		conn:   pc,
		addr:   pc.LocalAddr().String(),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Stop()
		case <-srv.stopCh:
		}
	}()
	go srv.serve(ctx, sanitizeRadiusSecret(cfg.Secret), nets, cfg.AllowInsecureNoMsgAuth, h)
	return srv, nil
}

func parseAllowedClients(entries []string) []*net.IPNet {
	var out []*net.IPNet
	addEntry := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, n, err := net.ParseCIDR(raw); err == nil {
			out = append(out, n)
			return
		}
		if ip := net.ParseIP(raw); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				out = append(out, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
			} else {
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
			}
			return
		}
		// Resolve hostname once at listener startup if configured (e.g. radius.internal).
		if ips, err := net.LookupIP(raw); err == nil {
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					out = append(out, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
				} else {
					out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)})
				}
			}
		}
	}
	for _, e := range entries {
		addEntry(e)
	}
	if len(out) == 0 {
		addEntry("127.0.0.1/8")
		addEntry("::1/128")
	}
	return out
}

func isAllowedRemote(remote net.Addr, allowed []*net.IPNet) bool {
	ua, ok := remote.(*net.UDPAddr)
	if !ok || ua.IP == nil {
		return false
	}
	for _, n := range allowed {
		if n.Contains(ua.IP) {
			return true
		}
	}
	return false
}

func (s *CoAServer) isStopping(ctx context.Context) bool {
	if s.stopCh != nil {
		select {
		case <-s.stopCh:
			return true
		default:
		}
	}
	return ctx.Err() != nil
}

func (s *CoAServer) serve(ctx context.Context, secret string, allowed []*net.IPNet, allowNoMsgAuth bool, h CoAHandlers) {
	if s.done != nil {
		defer close(s.done)
	}
	buf := make([]byte, 4096)
	for {
		if s.isStopping(ctx) {
			return
		}
		_ = s.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, remote, err := s.conn.ReadFrom(buf)
		if err != nil {
			if s.isStopping(ctx) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		if !isAllowedRemote(remote, allowed) {
			log.Printf("netpilot radius coa: dropped unauthorized source %s", remote)
			continue
		}
		if secret == "" {
			log.Printf("netpilot radius coa: dropped packet from %s (empty shared secret)", remote)
			continue
		}
		if n < 20 {
			continue
		}
		ln := int(binary.BigEndian.Uint16(buf[2:4]))
		if ln < 20 || ln > n {
			continue
		}
		pkt := make([]byte, ln)
		copy(pkt, buf[:ln])
		code := pkt[0]
		if code != CodeDisconnectRequest && code != CodeCoARequest {
			continue
		}
		id := pkt[1]
		var reqAuth [16]byte
		copy(reqAuth[:], pkt[4:20])

		// 1. Verify Request Authenticator: MD5(code + id + len + 16*0 + attrs + secret)
		expectedAuth := computeRequestAuth(code, id, pkt[20:], secret)
		if !hmac.Equal(reqAuth[:], expectedAuth[:]) {
			log.Printf("netpilot radius coa: invalid authenticator from %s", remote)
			continue
		}

		attrs, err := decodeAttrs(pkt[20:])
		if err != nil {
			continue
		}

		// 2. Verify Message-Authenticator strictly (RFC 5176 + BlastRADIUS hardening).
		hasMA := false
		maOK := true
		pos := 20
		for _, a := range attrs {
			if a.typ == attrMessageAuthenticator {
				hasMA = true
				if len(a.val) != 16 {
					maOK = false
					break
				}
				maCheck := make([]byte, len(pkt))
				copy(maCheck, pkt)
				for j := 0; j < 16; j++ {
					maCheck[pos+2+j] = 0
				}
				var zeros [16]byte
				copy(maCheck[4:20], zeros[:])
				expMA := computeMessageAuthenticator(maCheck, secret)
				if !hmac.Equal(a.val, expMA[:]) {
					maOK = false
					break
				}
			}
			pos += 2 + len(a.val)
		}
		if !maOK {
			log.Printf("netpilot radius coa: invalid Message-Authenticator from %s", remote)
			continue
		}
		if !hasMA && !allowNoMsgAuth {
			log.Printf("netpilot radius coa: rejected packet without Message-Authenticator from %s (strict mode)", remote)
			continue
		}

		if s.isStopping(ctx) {
			return
		}
		req := parseCoARequest(attrs)
		var res CoAResult
		if req.ConflictError != "" {
			res = CoAResult{OK: false, ErrorCause: ErrCauseInvalidRequest, ReplyMessage: req.ConflictError}
		} else if code == CodeDisconnectRequest {
			if h.OnDisconnectResult != nil {
				res = h.OnDisconnectResult(req)
			} else if h.OnDisconnect != nil && h.OnDisconnect(req) {
				res = CoAResult{OK: true}
			} else {
				res = CoAResult{OK: false, ErrorCause: ErrCauseSessionNotFound}
			}
		} else {
			if h.OnCoAResult != nil {
				res = h.OnCoAResult(req)
			} else if h.OnCoA != nil && h.OnCoA(req) {
				res = CoAResult{OK: true}
			} else {
				res = CoAResult{OK: false, ErrorCause: ErrCauseSessionNotFound}
			}
		}

		var respCode byte
		var respAttrs []rawAttr
		if code == CodeDisconnectRequest {
			if res.OK {
				respCode = CodeDisconnectACK
			} else {
				respCode = CodeDisconnectNAK
			}
		} else {
			if res.OK {
				respCode = CodeCoAACK
			} else {
				respCode = CodeCoANAK
			}
		}
		if !res.OK {
			cause := res.ErrorCause
			if cause == 0 {
				cause = ErrCauseSessionNotFound
			}
			respAttrs = append(respAttrs, uint32Attr(attrErrorCause, cause))
			if msg := strings.TrimSpace(res.ReplyMessage); msg != "" {
				if len(msg) > 250 {
					msg = msg[:250]
				}
				respAttrs = append(respAttrs, rawAttr{typ: attrReplyMessage, val: []byte(msg)})
			}
		}

		reply, err := buildSignedPacket(respCode, id, reqAuth, respAttrs, secret, true, true)
		if err != nil {
			continue
		}
		_, _ = s.conn.WriteTo(reply, remote)
	}
}

func setOnce(dst *string, val, name string, conflict *string) {
	if val == "" {
		return
	}
	if *dst != "" && *dst != val && *conflict == "" {
		*conflict = "conflicting " + name + " attributes"
		return
	}
	*dst = val
}

func setUint32Once(has *bool, dst *uint32, val uint32, name string, conflict *string) {
	if *has && *dst != val && *conflict == "" {
		*conflict = "conflicting " + name + " attributes"
		return
	}
	*has = true
	*dst = val
}

func setIntOnce(has *bool, dst *int, val int, name string, conflict *string) {
	if *has && *dst != val && *conflict == "" {
		*conflict = "conflicting " + name + " attributes"
		return
	}
	*has = true
	*dst = val
}

func parseMikrotikRateTokenStrict(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	low := strings.ToLower(raw)
	numPart := low
	switch low[len(low)-1] {
	case 'k', 'm', 'g':
		numPart = low[:len(low)-1]
	}
	if numPart == "" {
		return 0, false
	}
	dotCount := 0
	for i := 0; i < len(numPart); i++ {
		c := numPart[i]
		if c == '.' {
			dotCount++
			if dotCount > 1 {
				return 0, false
			}
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	return parseRateKbps(raw), true
}

func parseMikrotikRateLimitStrict(s string) (upKbps, downKbps int, ok bool) {
	tokens := strings.Fields(strings.TrimSpace(s))
	if len(tokens) == 0 {
		return 0, 0, false
	}
	parts := strings.SplitN(tokens[0], "/", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	up, okUp := parseMikrotikRateTokenStrict(parts[0])
	down, okDown := parseMikrotikRateTokenStrict(parts[1])
	if !okUp || !okDown {
		return 0, 0, false
	}
	return up, down, true
}

func parseCoARequest(attrs []rawAttr) CoARequest {
	var r CoARequest
	var chilliOctets, chilliGiga uint32
	var mtOctets, mtGiga uint32
	var hasChilliOctets, hasChilliGiga bool
	var hasMTOctets, hasMTGiga bool
	setErr := func(msg string) {
		if r.ConflictError == "" {
			r.ConflictError = msg
		}
	}
	for _, a := range attrs {
		switch a.typ {
		case attrUserName:
			setOnce(&r.Username, strings.TrimSpace(string(a.val)), "User-Name", &r.ConflictError)
		case attrAcctSessionID:
			setOnce(&r.SessionID, strings.TrimSpace(string(a.val)), "Acct-Session-Id", &r.ConflictError)
		case attrNASIdentifier:
			setOnce(&r.NASID, strings.TrimSpace(string(a.val)), "NAS-Identifier", &r.ConflictError)
		case attrNASIPAddress:
			if len(a.val) == 4 {
				setOnce(&r.NASIP, net.IP(a.val).String(), "NAS-IP-Address", &r.ConflictError)
			} else {
				setErr("invalid NAS-IP-Address length")
			}
		case attrFramedIPAddress:
			if len(a.val) == 4 {
				setOnce(&r.IP, net.IP(a.val).String(), "Framed-IP-Address", &r.ConflictError)
			} else {
				setErr("invalid Framed-IP-Address length")
			}
		case attrCallingStationID:
			setOnce(&r.MAC, strings.ToLower(strings.TrimSpace(string(a.val))), "Calling-Station-Id", &r.ConflictError)
		case attrSessionTimeout:
			if len(a.val) == 4 {
				setIntOnce(&r.HasSessionTimeout, &r.SessionTimeoutSec, int(binary.BigEndian.Uint32(a.val)), "Session-Timeout", &r.ConflictError)
			} else {
				setErr("invalid Session-Timeout length")
			}
		case attrIdleTimeout:
			if len(a.val) == 4 {
				setIntOnce(&r.HasIdleTimeout, &r.IdleTimeoutSec, int(binary.BigEndian.Uint32(a.val)), "Idle-Timeout", &r.ConflictError)
			} else {
				setErr("invalid Idle-Timeout length")
			}
		case attrVendorSpecific:
			if len(a.val) < 6 {
				setErr("malformed Vendor-Specific attribute")
				continue
			}
			vid := binary.BigEndian.Uint32(a.val[:4])
			sub := a.val[4:]
			for i := 0; i < len(sub); {
				if i+2 > len(sub) {
					setErr("truncated Vendor-Specific sub-attribute")
					break
				}
				vt := sub[i]
				vl := int(sub[i+1])
				if vl < 2 || i+vl > len(sub) {
					setErr("invalid Vendor-Specific sub-attribute length")
					break
				}
				vval := sub[i+2 : i+vl]
				i += vl
				switch vid {
				case vendorWISPr:
					if vt == wisprMaxDown || vt == wisprMaxUp {
						if len(vval) != 4 {
							setErr("invalid WISPr bandwidth attribute length")
							continue
						}
						bps := int(binary.BigEndian.Uint32(vval))
						kbps := (bps + 999) / 1000
						if vt == wisprMaxDown {
							setIntOnce(&r.HasDown, &r.DownloadKbps, kbps, "WISPr-Bandwidth-Max-Down", &r.ConflictError)
						} else {
							setIntOnce(&r.HasUp, &r.UploadKbps, kbps, "WISPr-Bandwidth-Max-Up", &r.ConflictError)
						}
					}
				case vendorChilliSpot:
					if vt == chilliMaxTotalOctets || vt == chilliMaxTotalGigawords {
						if len(vval) != 4 {
							setErr("invalid ChilliSpot quota attribute length")
							continue
						}
						v := binary.BigEndian.Uint32(vval)
						if vt == chilliMaxTotalOctets {
							setUint32Once(&hasChilliOctets, &chilliOctets, v, "ChilliSpot-Max-Total-Octets", &r.ConflictError)
						} else {
							setUint32Once(&hasChilliGiga, &chilliGiga, v, "ChilliSpot-Max-Total-Gigawords", &r.ConflictError)
						}
					}
				case vendorMikroTik:
					if vt == mikrotikRateLimit {
						up, down, ok := parseMikrotikRateLimitStrict(string(vval))
						if !ok {
							setErr("invalid Mikrotik-Rate-Limit value")
							continue
						}
						setIntOnce(&r.HasUp, &r.UploadKbps, up, "upload rate limit", &r.ConflictError)
						setIntOnce(&r.HasDown, &r.DownloadKbps, down, "download rate limit", &r.ConflictError)
					} else if vt == mikrotikTotalLimit || vt == mikrotikTotalLimitGiga {
						if len(vval) != 4 {
							setErr("invalid Mikrotik quota attribute length")
							continue
						}
						v := binary.BigEndian.Uint32(vval)
						if vt == mikrotikTotalLimit {
							setUint32Once(&hasMTOctets, &mtOctets, v, "Mikrotik-Total-Limit", &r.ConflictError)
						} else {
							setUint32Once(&hasMTGiga, &mtGiga, v, "Mikrotik-Total-Limit-Gigawords", &r.ConflictError)
						}
					}
				}
			}
		}
	}
	hasChilli := hasChilliOctets || hasChilliGiga
	hasMT := hasMTOctets || hasMTGiga
	if hasChilli && hasMT {
		chilliTotal := TotalBytesFromGigawords(chilliOctets, chilliGiga)
		mtTotal := TotalBytesFromGigawords(mtOctets, mtGiga)
		if chilliTotal != mtTotal {
			setErr("conflicting ChilliSpot and Mikrotik quota attributes")
		}
	}
	if hasChilli {
		r.HasLimit = true
		r.TrafficLimitBytes = int64(TotalBytesFromGigawords(chilliOctets, chilliGiga))
	} else if hasMT {
		r.HasLimit = true
		r.TrafficLimitBytes = int64(TotalBytesFromGigawords(mtOctets, mtGiga))
	}
	return r
}
