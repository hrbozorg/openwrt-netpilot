package portal

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	challengeTTL     = 5 * time.Minute
	challengeMaxKeep = 128
)

type radiusChallenge struct {
	username string
	state    []byte
	ip       string
	mac      string
	prompt   string
	redirect string
	expires  time.Time
}

type challengeStore struct {
	mu    sync.Mutex
	items map[string]radiusChallenge
}

func (c *challengeStore) put(ch radiusChallenge) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw[:])
	now := time.Now()
	ch.expires = now.Add(challengeTTL)

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = map[string]radiusChallenge{}
	}
	if len(c.items) >= challengeMaxKeep {
		for k, v := range c.items {
			if now.After(v.expires) {
				delete(c.items, k)
			}
		}
	}
	c.items[tok] = ch
	return tok, nil
}

func (c *challengeStore) get(tok string) (radiusChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		return radiusChallenge{}, false
	}
	ch, ok := c.items[tok]
	if !ok || time.Now().After(ch.expires) {
		delete(c.items, tok)
		return radiusChallenge{}, false
	}
	return ch, true
}

func (c *challengeStore) take(tok string) (radiusChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		return radiusChallenge{}, false
	}
	ch, ok := c.items[tok]
	delete(c.items, tok)
	if !ok || time.Now().After(ch.expires) {
		return radiusChallenge{}, false
	}
	return ch, true
}

func renderChallengePage(w http.ResponseWriter, tok, prompt, errMsg string) {
	if strings.TrimSpace(prompt) == "" {
		prompt = "Enter your verification / OTP code to complete login."
	}
	errHTML := ""
	if strings.TrimSpace(errMsg) != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, html.EscapeString(errMsg))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verification Required — NetPilot</title>
<style>
body{font-family:system-ui,-apple-system,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:16px}
.card{background:#fff;border:1px solid #cbd5e1;border-radius:10px;max-width:380px;width:100%%;padding:24px;box-shadow:0 6px 24px rgba(15,23,42,.08)}
h1{font-size:18px;margin:0 0 8px}
p{font-size:14px;color:#475569;margin:0 0 16px;line-height:1.5}
.err{background:#fee2e2;color:#991b1b;padding:8px 10px;border-radius:6px;font-size:13px;margin-bottom:12px}
input[type=text]{width:100%%;box-sizing:border-box;padding:10px 12px;border:1px solid #94a3b8;border-radius:6px;font-size:15px;margin-bottom:12px}
button{width:100%%;padding:10px;border:0;border-radius:6px;background:#0284c7;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
a{display:block;text-align:center;margin-top:12px;font-size:13px;color:#475569;text-decoration:none}
</style>
</head>
<body>
<div class="card">
<h1>Additional Verification Required</h1>
<p>%s</p>
%s
<form method="post" action="/portal/login">
<input type="hidden" name="challenge_token" value="%s">
<input type="text" name="otp" autocomplete="one-time-code" placeholder="Verification code" required autofocus>
<button type="submit">Verify &amp; Connect</button>
</form>
<a href="/portal/login">Cancel and start over</a>
</div>
</body>
</html>`, html.EscapeString(prompt), errHTML, html.EscapeString(tok))
}
