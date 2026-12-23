package portal

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var validSessionHex = regexp.MustCompile(`^[0-9a-fA-F]{16,64}$`)

const authCacheTTL = 30 * time.Second

type cachedSession struct {
	expires time.Time
	allowed bool
}

type authFlight struct {
	wg      sync.WaitGroup
	allowed bool
}

type authCache struct {
	mu       sync.Mutex
	items    map[string]cachedSession
	inflight map[string]*authFlight
}

func (c *authCache) get(tok string) (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		return false, false
	}
	v, ok := c.items[tok]
	if !ok || time.Now().After(v.expires) {
		delete(c.items, tok)
		return false, false
	}
	return v.allowed, true
}

func (c *authCache) set(tok string, allowed bool, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = map[string]cachedSession{}
	}
	if len(c.items) > 256 {
		now := time.Now()
		for k, v := range c.items {
			if now.After(v.expires) {
				delete(c.items, k)
			}
		}
	}
	c.items[tok] = cachedSession{expires: time.Now().Add(ttl), allowed: allowed}
}

func isNonZeroSessionToken(tok string) bool {
	if !validSessionHex.MatchString(tok) {
		return false
	}
	return strings.Trim(tok, "0") != ""
}

func (s *Server) verifySessionToken(tok string) bool {
	tok = strings.TrimSpace(tok)
	if !isNonZeroSessionToken(tok) {
		return false
	}
	if ok, hit := s.authCache.get(tok); hit {
		return ok
	}

	// Deduplicate concurrent cache misses for the same token so parallel LuCI calls
	// spawn only one `ubus call session access` subprocess.
	s.authCache.mu.Lock()
	if s.authCache.inflight == nil {
		s.authCache.inflight = map[string]*authFlight{}
	}
	if fl, busy := s.authCache.inflight[tok]; busy {
		s.authCache.mu.Unlock()
		fl.wg.Wait()
		return fl.allowed
	}
	fl := &authFlight{}
	fl.wg.Add(1)
	s.authCache.inflight[tok] = fl
	s.authCache.mu.Unlock()

	var allowed bool
	if s.AuthSessionFn != nil {
		allowed = s.AuthSessionFn(tok)
	} else {
		allowed = verifyUbusSession(tok)
	}
	if allowed {
		s.authCache.set(tok, true, authCacheTTL)
	}
	fl.allowed = allowed
	s.authCache.mu.Lock()
	delete(s.authCache.inflight, tok)
	s.authCache.mu.Unlock()
	fl.wg.Done()
	return allowed
}

func (s *Server) verifyCredentials(username, password string) (string, bool) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "root"
	}
	if s.AuthLoginFn != nil {
		tok, ok := s.AuthLoginFn(username, password)
		if ok && isNonZeroSessionToken(tok) {
			s.authCache.set(tok, true, authCacheTTL)
		}
		return tok, ok
	}
	tok, ok := ubusSessionLogin(username, password)
	if ok && isNonZeroSessionToken(tok) {
		s.authCache.set(tok, true, authCacheTTL)
	}
	return tok, ok
}

func verifyUbusSession(tok string) bool {
	if _, err := exec.LookPath("ubus"); err != nil {
		return false
	}
	payload, _ := json.Marshal(map[string]string{
		"ubus_rpc_session": tok,
		"scope":            "uci",
		"object":           "netpilot",
		"function":         "write",
	})
	out, err := exec.Command("ubus", "call", "session", "access", string(payload)).Output()
	if err != nil {
		return false
	}
	var res struct {
		Access bool `json:"access"`
	}
	return json.Unmarshal(out, &res) == nil && res.Access
}

func ubusSessionLogin(username, password string) (string, bool) {
	if _, err := exec.LookPath("ubus"); err != nil {
		return "", false
	}
	payload, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})
	out, err := exec.Command("ubus", "call", "session", "login", string(payload)).Output()
	if err != nil {
		return "", false
	}
	var res struct {
		Session string `json:"ubus_rpc_session"`
	}
	if json.Unmarshal(out, &res) != nil || !isNonZeroSessionToken(res.Session) {
		return "", false
	}
	return res.Session, true
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if s.DisableAuth {
		return true
	}
	if tok := strings.TrimSpace(r.Header.Get("X-LuCI-Session")); tok != "" {
		return s.verifySessionToken(tok)
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		return s.verifySessionToken(strings.TrimPrefix(authz, "Bearer "))
	}
	if strings.HasPrefix(authz, "Basic ") {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(authz, "Basic ")))
		if err != nil {
			return false
		}
		parts := strings.SplitN(string(raw), ":", 2)
		if len(parts) != 2 {
			return false
		}
		_, ok := s.verifyCredentials(parts[0], parts[1])
		return ok
	}
	return false
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="NetPilot (OpenWrt)"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required (OpenWrt LuCI session or root credentials)"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ip := clientIP(r)
	if allowed, retry := s.loginLimiter.allow(ip); !allowed {
		s.recordEvent("warn", "auth", "Rate-limited admin API login ip="+ip)
		w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed login attempts; please wait and retry"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Username) == "" {
		req.Username = "root"
	}
	tok, ok := s.verifyCredentials(req.Username, req.Password)
	if !ok {
		s.loginLimiter.recordFail(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid OpenWrt username or password"})
		return
	}
	s.loginLimiter.reset(ip)
	writeJSON(w, http.StatusOK, map[string]string{
		"token":    tok,
		"username": req.Username,
	})
}

func isSameOriginHost(origin, reqHost string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	oHost := u.Hostname()
	rHost := reqHost
	if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil {
		rHost = h
	}
	return oHost != "" && strings.EqualFold(oHost, rHost)
}
