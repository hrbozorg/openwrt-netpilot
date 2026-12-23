package portal

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const defaultThemeDir = "/etc/netpilot/theme"

var builtinPortalTemplates = map[string]string{
	"index.html":    defaultPortalIndexHTML,
	"login.html":    defaultPortalLoginHTML,
	"status.html":   defaultPortalStatusHTML,
	"register.html": defaultPortalRegisterHTML,
	"4xx.html":      defaultPortal4xxHTML,
	"5xx.html":      defaultPortal5xxHTML,
}

func (s *Server) themeDir() string {
	if s.ThemeDir != "" {
		return s.ThemeDir
	}
	return defaultThemeDir
}

func (s *Server) handleThemeStatus(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.getThemeStatus())
	case http.MethodDelete:
		_ = os.RemoveAll(s.themeDir())
		writeJSON(w, http.StatusOK, s.getThemeStatus())
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) getThemeStatus() map[string]any {
	dir := s.themeDir()
	_, err := os.Stat(filepath.Join(dir, "index.html"))
	var files []string
	if err == nil {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, e error) error {
			if e == nil && !info.IsDir() {
				if rel, rErr := filepath.Rel(dir, p); rErr == nil {
					files = append(files, filepath.ToSlash(rel))
				}
			}
			return nil
		})
	}
	return map[string]any{
		"custom": err == nil,
		"dir":    dir,
		"files":  files,
	}
}

func (s *Server) handleThemeTemplateZip(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entries := []struct {
		name string
		body string
	}{
		{"index.html", defaultPortalIndexHTML},
		{"login.html", defaultPortalLoginHTML},
		{"status.html", defaultPortalStatusHTML},
		{"register.html", defaultPortalRegisterHTML},
		{"4xx.html", defaultPortal4xxHTML},
		{"5xx.html", defaultPortal5xxHTML},
		{"portal.css", defaultPortalCSS},
		{"portal.js", defaultPortalJS},
		{"README.txt", templateReadmeTXT},
	}
	for _, e := range entries {
		f, err := zw.Create(e.name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = f.Write([]byte(e.body))
	}
	_ = zw.Close()

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="template.zip"`)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleThemeUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20) // 5MB limit

	var zipBytes []byte
	var err error
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err = r.ParseMultipartForm(5 << 20); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		file, _, fErr := r.FormFile("theme")
		if fErr != nil {
			file, _, fErr = r.FormFile("file")
		}
		if fErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing 'theme' zip file field"})
			return
		}
		defer file.Close()
		zipBytes, err = io.ReadAll(file)
	} else {
		zipBytes, err = io.ReadAll(r.Body)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid zip file: " + err.Error()})
		return
	}

	// Verify index.html exists (either at root or inside one top-level folder)
	prefix := ""
	hasIndex := false
	for _, f := range zr.File {
		name := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if name == "index.html" {
			hasIndex = true
			prefix = ""
			break
		}
		if strings.HasSuffix(name, "/index.html") && strings.Count(name, "/") == 1 {
			hasIndex = true
			prefix = strings.TrimSuffix(name, "index.html")
			break
		}
	}
	if !hasIndex {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "theme.zip must contain index.html"})
		return
	}

	dir := s.themeDir()
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	cleanBase := filepath.Clean(dir) + string(os.PathSeparator)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(f.Name), "./")
		if prefix != "" {
			if !strings.HasPrefix(rel, prefix) {
				continue
			}
			rel = strings.TrimPrefix(rel, prefix)
		}
		if rel == "" || strings.HasPrefix(rel, "__MACOSX") {
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if !strings.HasPrefix(filepath.Clean(dst), cleanBase) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("unsafe path in zip: %s", f.Name)})
			return
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		rc, err := f.Open()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		out, err := os.Create(dst)
		if err != nil {
			rc.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 2<<20))
		out.Close()
		rc.Close()
		if copyErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": copyErr.Error()})
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.getThemeStatus())
}

func (s *Server) handleThemeAsset(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/portal/theme/")
	rel = filepath.Clean(filepath.FromSlash(rel))
	if rel == "." || strings.HasPrefix(rel, "..") {
		s.renderPortalError(w, http.StatusNotFound, "Asset not found")
		return
	}
	customPath := filepath.Join(s.themeDir(), rel)
	if info, err := os.Stat(customPath); err == nil && !info.IsDir() {
		http.ServeFile(w, r, customPath)
		return
	}
	switch filepath.ToSlash(rel) {
	case "portal.css", "style.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte(defaultPortalCSS))
	case "portal.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(defaultPortalJS))
	case "favicon.svg":
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(defaultFaviconSVG))
	default:
		s.renderPortalError(w, http.StatusNotFound, "Requested theme asset was not found.")
	}
}

func (s *Server) handleLuciStatic(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/luci-static/")
	cleanRel := filepath.Clean(filepath.FromSlash(rel))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		http.NotFound(w, r)
		return
	}
	diskPath := filepath.Join("/www/luci-static", cleanRel)
	if info, err := os.Stat(diskPath); err == nil && !info.IsDir() {
		http.ServeFile(w, r, diskPath)
		return
	}
	switch filepath.ToSlash(cleanRel) {
	case "bootstrap/logo.svg":
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte(defaultFaviconSVG))
	case "bootstrap/cascade.css", "bootstrap/mobile.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		_, _ = w.Write([]byte("/* OpenWrt LuCI fallback */\n"))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) renderPortalPage(w http.ResponseWriter, statusCode int, pageName string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	if _, ok := data["Hostname"]; !ok {
		sys := s.getSystemInfo()
		data["Hostname"] = sys.Hostname
		data["Description"] = sys.Description
	}
	if _, ok := data["BrandColor"]; !ok {
		ps := s.getPortalSettings()
		data["Lang"] = ps.Lang
		data["Dir"] = ps.Dir
		data["BrandColor"] = ps.BrandColor
		if ps.BrandLogoURL != "" {
			data["BrandLogoURL"] = ps.BrandLogoURL
		} else {
			data["BrandLogoURL"] = "/luci-static/bootstrap/logo.svg"
		}
	}
	fallback, ok := builtinPortalTemplates[pageName]
	if !ok {
		fallback = defaultPortalIndexHTML
	}
	raw := fallback
	customPath := filepath.Join(s.themeDir(), pageName)
	if b, err := os.ReadFile(customPath); err == nil {
		raw = string(b)
	}
	tpl, err := template.New(pageName).Parse(raw)
	if err != nil {
		tpl = template.Must(template.New(pageName).Parse(fallback))
	}
	var buf bytes.Buffer
	if execErr := tpl.Execute(&buf, data); execErr != nil {
		tpl = template.Must(template.New(pageName).Parse(fallback))
		buf.Reset()
		_ = tpl.Execute(&buf, data)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(statusCode)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) renderPortalHTML(w http.ResponseWriter, data map[string]any) {
	s.renderPortalPage(w, http.StatusOK, "index.html", data)
}

func (s *Server) renderPortalError(w http.ResponseWriter, statusCode int, errMsg string) {
	sys := s.getSystemInfo()
	page := "4xx.html"
	if statusCode >= 500 {
		page = "5xx.html"
	}
	s.renderPortalPage(w, statusCode, page, map[string]any{
		"Hostname":    sys.Hostname,
		"Description": sys.Description,
		"StatusCode":  statusCode,
		"StatusText":  http.StatusText(statusCode),
		"Error":       errMsg,
	})
}

const defaultFaviconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#0d6efd"/>
  <path d="M16 36c9-9 23-9 32 0M22 43c6-6 14-6 20 0M32 49h.01" stroke="#fff" stroke-width="4" stroke-linecap="round" fill="none"/>
</svg>`

const defaultPortalCSS = `:root {
	--np-accent: #0069d6;
	--np-success: #2e8540;
	--np-danger: #c9302c;
}

body.np-portal-body {
	margin: 0;
	min-height: 100vh;
	background: var(--background-color-medium, #f5f5f5);
	color: var(--text-color-high, #222);
	font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
}

.np-portal-shell {
	max-width: 540px;
	margin: 2rem auto;
	padding: 0 12px;
}

.np-header {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 12px;
	margin-bottom: 12px;
	padding: 10px 14px;
	background: var(--background-color-high, #fff);
	border: 1px solid var(--border-color-high, #ccc);
	border-radius: 4px;
}

.np-brand {
	display: flex;
	align-items: center;
	gap: 10px;
	text-decoration: none;
	color: inherit;
	font-weight: 600;
	font-size: 16px;
}

.np-brand img {
	width: 28px;
	height: 28px;
	flex-shrink: 0;
}

.np-brand-text {
	display: flex;
	flex-direction: column;
	line-height: 1.2;
}

.np-brand-name {
	font-weight: 600;
	font-size: 16px;
}

.np-brand-desc {
	font-weight: 400;
	font-size: 12px;
	opacity: 0.75;
}

.np-nav {
	display: flex;
	gap: 10px;
	flex-wrap: wrap;
	font-size: 13px;
}

.np-nav a {
	text-decoration: none;
	color: var(--primary-color-high, var(--np-accent));
}

.np-nav a:hover {
	text-decoration: underline;
}

.np-card {
	background: var(--background-color-high, #fff);
	border: 1px solid var(--border-color-high, #ccc);
	border-radius: 4px;
	padding: 16px 18px;
	box-shadow: 0 1px 3px rgba(0, 0, 0, 0.06);
}

.np-card h2 {
	margin-top: 0;
	font-size: 18px;
}

.np-progress-wrap {
	width: 100%;
	height: 10px;
	background: var(--background-color-low, #e9ecef);
	border: 1px solid var(--border-color-high, #ccc);
	border-radius: 4px;
	overflow: hidden;
	margin-top: 4px;
}

.np-progress-bar {
	height: 100%;
	background: var(--primary-color-medium, var(--np-accent));
	width: 0%;
	transition: width 0.25s ease;
}

.np-actions {
	display: flex;
	gap: 8px;
	flex-wrap: wrap;
	margin-top: 14px;
}

.np-kv-table {
	width: 100%;
	border-collapse: collapse;
	margin-top: 8px;
}

.np-kv-table th,
.np-kv-table td {
	text-align: left;
	padding: 7px 8px;
	border-bottom: 1px solid var(--border-color-medium, #e5e5e5);
	font-size: 13px;
}

.np-kv-table th {
	width: 42%;
	opacity: 0.85;
	font-weight: 600;
}

.np-footer {
	margin-top: 14px;
	text-align: center;
	font-size: 12px;
	opacity: 0.75;
}

.np-portal-shell .alert-message {
	padding: 9px 12px;
	border-radius: 4px;
	margin-bottom: 12px;
	border: 1px solid #bce8f1;
	background: #d9edf7;
	color: #31708f;
	font-size: 13px;
}
.np-portal-shell .alert-message.error {
	border-color: #ebccd1;
	background: #f2dede;
	color: #a94442;
}
.np-portal-shell .alert-message.success {
	border-color: #d6e9c6;
	background: #dff0d8;
	color: #3c763d;
}
.np-portal-shell .alert-message.warning {
	border-color: #faebcc;
	background: #fcf8e3;
	color: #8a6d3b;
}

[dir="rtl"] .np-kv-table th,
[dir="rtl"] .np-kv-table td {
	text-align: right;
}

.np-tos-box {
	margin-top: 10px;
	font-size: 12px;
	display: flex;
	align-items: flex-start;
	gap: 6px;
}

.np-divider {
	border: 0;
	border-top: 1px solid var(--border-color-medium, #e5e5e5);
	margin: 14px 0;
}

@media (max-width: 520px) {
	.np-portal-shell {
		margin: 0.75rem auto;
	}
	.np-header {
		flex-direction: column;
		align-items: flex-start;
	}
}`

const defaultPortalJS = `(function() {
	'use strict';

	if (document.body && document.body.innerHTML.indexOf('{{') !== -1) {
		var clean = document.body.innerHTML.replace(/\{\{[^}]*\}\}/g, '');
		if (clean !== document.body.innerHTML) {
			document.body.innerHTML = clean;
		}
		document.querySelectorAll('.np-template-only').forEach(function(el) {
			if (!el.textContent.trim()) el.style.display = 'none';
		});
		var banner = document.getElementById('np_static_preview_note');
		if (banner) banner.style.display = 'block';
	}

	var bar = document.getElementById('np_quota_bar');
	if (bar) {
		var used = parseFloat(bar.getAttribute('data-used') || '0');
		var limit = parseFloat(bar.getAttribute('data-limit') || '0');
		if (limit > 0) {
			var pct = Math.min(100, Math.max(0, (used / limit) * 100));
			bar.style.width = pct.toFixed(1) + '%';
		}
	}

	var refreshChk = document.getElementById('np_auto_refresh');
	if (refreshChk) {
		try {
			if (window.sessionStorage.getItem('np_status_autorefresh') === '1') {
				refreshChk.checked = true;
			}
		} catch (e) {}
		refreshChk.addEventListener('change', function() {
			try { window.sessionStorage.setItem('np_status_autorefresh', refreshChk.checked ? '1' : '0'); } catch (e) {}
			if (refreshChk.checked) window.location.reload();
		});
		if (refreshChk.checked) {
			window.setTimeout(function() { window.location.reload(); }, 10000);
		}
	}
})();`

const defaultPortalIndexHTML = `<!DOCTYPE html>
<html lang="{{if .Lang}}{{.Lang}}{{else}}en{{end}}" dir="{{if .Dir}}{{.Dir}}{{else}}ltr{{end}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}}{{if .Description}} — {{.Description}}{{end}}</title>
  <link rel="icon" href="{{if .BrandLogoURL}}{{.BrandLogoURL}}{{else}}/luci-static/bootstrap/logo.svg{{end}}">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
  {{if .BrandColor}}<style>:root{--np-accent:{{.BrandColor}};}</style>{{end}}
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="{{if .BrandLogoURL}}{{.BrandLogoURL}}{{else}}/luci-static/bootstrap/logo.svg{{end}}" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/login">Login</a>
        <a href="/portal/status">Status</a>
        {{if .RegisterEnabled}}<a href="/portal/register">Register</a>{{end}}
      </nav>
    </header>

    {{if .Error}}<div class="alert-message error np-template-only">{{.Error}}</div>{{end}}
    {{if .Success}}<div class="alert-message success np-template-only">{{.Success}}</div>{{end}}

    {{if .Authenticated}}
    <section class="np-card cbi-section" style="margin-bottom:14px">
      <h2>Connected</h2>
      <p class="cbi-map-descr">Your device (<strong>{{.ClientIP}}</strong>) is currently authenticated as <strong>{{.Username}}</strong>.</p>
      <div class="np-actions">
        <a class="cbi-button cbi-button-action" href="/portal/status">View Session Status</a>
        <form method="POST" action="/portal/logout" style="margin:0">
          <button class="cbi-button cbi-button-reset" type="submit">Logout</button>
        </form>
      </div>
    </section>
    {{end}}

    <section class="np-card cbi-section">
      <h2>Sign in to {{.Hostname}}</h2>
      <p class="cbi-map-descr">{{if .WelcomeText}}{{.WelcomeText}}{{else if .Description}}{{.Description}}{{else}}Enter your Wi-Fi / LAN access credentials to continue.{{end}}</p>

      <form method="POST" action="/portal/login">
        {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
        <div class="cbi-value">
          <label class="cbi-value-title" for="np_user">Username</label>
          <div class="cbi-value-field">
            <input id="np_user" class="cbi-input-text" type="text" name="username" placeholder="Username" required autocomplete="username" style="width:100%">
          </div>
        </div>
        <div class="cbi-value">
          <label class="cbi-value-title" for="np_pass">Password</label>
          <div class="cbi-value-field">
            <input id="np_pass" class="cbi-input-text" type="password" name="password" placeholder="Password" required autocomplete="current-password" style="width:100%">
          </div>
        </div>
        {{if .TOSEnabled}}
        <label class="np-tos-box"><input type="checkbox" name="tos" required> <span>{{.TOSText}}</span></label>
        {{end}}
        <div class="np-actions">
          <button class="cbi-button cbi-button-apply" type="submit" style="background:var(--np-accent);border-color:var(--np-accent);color:#fff">Sign in</button>
          {{if .RegisterEnabled}}
          <a class="cbi-button cbi-button-action" href="/portal/register">Register</a>
          {{end}}
        </div>
      </form>

      {{if .VoucherEnabled}}
      <hr class="np-divider">
      <form method="POST" action="/portal/voucher">
        {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
        <div class="cbi-value">
          <label class="cbi-value-title" for="np_voucher">Voucher Code</label>
          <div class="cbi-value-field" style="display:flex;gap:8px;flex-wrap:wrap">
            <input id="np_voucher" class="cbi-input-text" type="text" name="code" placeholder="NP-XXXX-XXXX" required style="flex:1;min-width:140px;text-transform:uppercase">
            <button class="cbi-button cbi-button-action" type="submit">Redeem</button>
          </div>
        </div>
        {{if .TOSEnabled}}
        <label class="np-tos-box"><input type="checkbox" name="tos" required> <span>{{.TOSText}}</span></label>
        {{end}}
      </form>
      {{end}}

      {{if .GuestEnabled}}
      <hr class="np-divider">
      <form method="POST" action="/portal/guest">
        {{if .NextURL}}<input type="hidden" name="next" value="{{.NextURL}}">{{end}}
        {{if .TOSEnabled}}
        <label class="np-tos-box" style="margin-bottom:8px"><input type="checkbox" name="tos" required> <span>{{.TOSText}}</span></label>
        {{end}}
        <button class="cbi-button cbi-button-positive" type="submit">Continue as Guest</button>
      </form>
      {{end}}
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const defaultPortalLoginHTML = `<!DOCTYPE html>
<html lang="{{if .Lang}}{{.Lang}}{{else}}en{{end}}" dir="{{if .Dir}}{{.Dir}}{{else}}ltr{{end}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}} — Login</title>
  <link rel="icon" href="{{if .BrandLogoURL}}{{.BrandLogoURL}}{{else}}/luci-static/bootstrap/logo.svg{{end}}">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
  {{if .BrandColor}}<style>:root{--np-accent:{{.BrandColor}};}</style>{{end}}
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="/luci-static/bootstrap/logo.svg" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/login">Login</a>
        <a href="/portal/status">Status</a>
        {{if .RegisterEnabled}}<a href="/portal/register">Register</a>{{end}}
      </nav>
    </header>

    {{if .Error}}<div class="alert-message error np-template-only">{{.Error}}</div>{{end}}
    {{if .Success}}<div class="alert-message success np-template-only">{{.Success}}</div>{{end}}

    <section class="np-card cbi-section">
      <h2>Account Login</h2>
      <p class="cbi-map-descr">Authenticate to unlock internet access.</p>

      <form method="POST" action="/portal/login">
        <div class="cbi-value">
          <label class="cbi-value-title" for="login_user">Username</label>
          <div class="cbi-value-field">
            <input id="login_user" class="cbi-input-text" type="text" name="username" placeholder="Username" required autocomplete="username" style="width:100%">
          </div>
        </div>
        <div class="cbi-value">
          <label class="cbi-value-title" for="login_pass">Password</label>
          <div class="cbi-value-field">
            <input id="login_pass" class="cbi-input-text" type="password" name="password" placeholder="Password" required autocomplete="current-password" style="width:100%">
          </div>
        </div>
        <div class="np-actions">
          <button class="cbi-button cbi-button-apply" type="submit">Sign in</button>
          {{if .RegisterEnabled}}
          <a class="cbi-button cbi-button-action" href="/portal/register">Create Account</a>
          {{end}}
        </div>
      </form>

      {{if .GuestEnabled}}
      <form method="POST" action="/portal/guest" style="margin-top:10px">
        <button class="cbi-button cbi-button-positive" type="submit">Continue as Guest</button>
      </form>
      {{end}}
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const defaultPortalStatusHTML = `<!DOCTYPE html>
<html lang="{{if .Lang}}{{.Lang}}{{else}}en{{end}}" dir="{{if .Dir}}{{.Dir}}{{else}}ltr{{end}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}} — Session Status</title>
  <link rel="icon" href="{{if .BrandLogoURL}}{{.BrandLogoURL}}{{else}}/luci-static/bootstrap/logo.svg{{end}}">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
  {{if .BrandColor}}<style>:root{--np-accent:{{.BrandColor}};}</style>{{end}}
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="/luci-static/bootstrap/logo.svg" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/login">Login</a>
        <a href="/portal/status">Status</a>
        {{if .RegisterEnabled}}<a href="/portal/register">Register</a>{{end}}
      </nav>
    </header>

    {{if .Error}}<div class="alert-message error np-template-only">{{.Error}}</div>{{end}}
    {{if .Success}}<div class="alert-message success np-template-only">{{.Success}}</div>{{end}}

    <section class="np-card cbi-section">
      {{if .Authenticated}}
      <h2>Connection Active</h2>
      <table class="np-kv-table">
        <tr><th>Username</th><td><strong>{{.Username}}</strong>{{if .IsGuest}} (Guest){{end}}</td></tr>
        <tr><th>IP Address</th><td>{{.ClientIP}}</td></tr>
        <tr><th>MAC Address</th><td>{{.ClientMAC}}</td></tr>
        <tr><th>Speed Limit (Down / Up)</th><td>{{.DownloadKbps}} / {{.UploadKbps}} Kbps (0 = unlimited)</td></tr>
        <tr>
          <th>Traffic Quota</th>
          <td>
            <div>{{.TrafficUsedMB}} / {{if gt .TrafficLimitMB 0}}{{.TrafficLimitMB}} MB{{else}}Unlimited{{end}}</div>
            {{if gt .TrafficLimitMB 0}}
            <div class="np-progress-wrap">
              <div id="np_quota_bar" class="np-progress-bar" data-used="{{.TrafficUsedMB}}" data-limit="{{.TrafficLimitMB}}"></div>
            </div>
            {{end}}
          </td>
        </tr>
        {{if .OutgoingIface}}<tr><th>Outgoing Route</th><td>{{.OutgoingIface}}</td></tr>{{end}}
        <tr><th>Expires</th><td>{{if .ExpiresAt}}{{.ExpiresAt}}{{else}}Unlimited{{end}}</td></tr>
        {{if .StartedAt}}<tr><th>Connected Since</th><td>{{.StartedAt}}</td></tr>{{end}}
      </table>

      <div class="np-actions" style="align-items:center;justify-content:space-between">
        <label style="font-size:13px;display:inline-flex;align-items:center;gap:6px">
          <input id="np_auto_refresh" type="checkbox"> Auto-refresh (10s)
        </label>
        <form method="POST" action="/portal/logout" style="margin:0">
          <button class="cbi-button cbi-button-remove" type="submit">Logout &amp; Disconnect</button>
        </form>
      </div>
      {{else}}
      <h2>Not Connected</h2>
      <p class="cbi-map-descr">No active captive portal session was found for <strong>{{.ClientIP}}</strong>.</p>
      <div class="np-actions">
        <a class="cbi-button cbi-button-apply" href="/portal/login">Go to Login</a>
      </div>
      {{end}}
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const defaultPortalRegisterHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}} — Register</title>
  <link rel="icon" href="/luci-static/bootstrap/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="/luci-static/bootstrap/logo.svg" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/login">Login</a>
        <a href="/portal/status">Status</a>
      </nav>
    </header>

    {{if .Error}}<div class="alert-message error np-template-only">{{.Error}}</div>{{end}}
    {{if .Success}}<div class="alert-message success np-template-only">{{.Success}}</div>{{end}}

    <section class="np-card cbi-section">
      <h2>Self-Registration</h2>
      {{if .RegisterEnabled}}
      <p class="cbi-map-descr">Create an account to access the network.</p>
      {{if .RequireApproval}}<div class="alert-message warning np-template-only">New accounts require OpenWrt administrator approval in NetPilot before internet access is granted.</div>{{end}}
      <form method="POST" action="/portal/register">
        <div class="cbi-value">
          <label class="cbi-value-title" for="reg_user">Username</label>
          <div class="cbi-value-field">
            <input id="reg_user" class="cbi-input-text" type="text" name="username" minlength="3" maxlength="32" required autocomplete="username" style="width:100%">
          </div>
        </div>
        <div class="cbi-value">
          <label class="cbi-value-title" for="reg_pass">Password</label>
          <div class="cbi-value-field">
            <input id="reg_pass" class="cbi-input-text" type="password" name="password" minlength="4" required autocomplete="new-password" style="width:100%">
          </div>
        </div>
        <div class="cbi-value">
          <label class="cbi-value-title" for="reg_pass2">Confirm Password</label>
          <div class="cbi-value-field">
            <input id="reg_pass2" class="cbi-input-text" type="password" name="confirm_password" minlength="4" required autocomplete="new-password" style="width:100%">
          </div>
        </div>
        <div class="np-actions">
          <button class="cbi-button cbi-button-apply" type="submit">{{if .RequireApproval}}Submit Registration{{else}}Register &amp; Connect{{end}}</button>
          <a class="cbi-button cbi-button-reset" href="/portal/login">Back to Login</a>
        </div>
      </form>
      {{else}}
      <div class="alert-message warning">Self-registration is disabled by the network administrator.</div>
      <div class="np-actions">
        <a class="cbi-button cbi-button-apply" href="/portal/login">Back to Login</a>
      </div>
      {{end}}
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const defaultPortal4xxHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}} — Request Error ({{.StatusCode}})</title>
  <link rel="icon" href="/luci-static/bootstrap/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="/luci-static/bootstrap/logo.svg" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/login">Login</a>
        <a href="/portal/status">Status</a>
      </nav>
    </header>

    <section class="np-card cbi-section">
      <h2>Error {{if .StatusCode}}{{.StatusCode}}{{else}}404{{end}} — {{if .StatusText}}{{.StatusText}}{{else}}Page Not Found{{end}}</h2>
      <div class="alert-message warning">
        {{if .Error}}{{.Error}}{{else}}The requested captive portal page or resource could not be found.{{end}}
      </div>
      <div class="np-actions">
        <a class="cbi-button cbi-button-apply" href="/portal">Return to Portal</a>
        <a class="cbi-button cbi-button-action" href="/portal/login">Login Page</a>
      </div>
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const defaultPortal5xxHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{.Hostname}} — Server Error ({{.StatusCode}})</title>
  <link rel="icon" href="/luci-static/bootstrap/logo.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/luci-static/bootstrap/cascade.css">
  <link rel="stylesheet" href="/luci-static/bootstrap/mobile.css">
  <link rel="stylesheet" href="/portal/theme/portal.css">
</head>
<body class="np-portal-body">
  <div class="np-portal-shell cbi-map">
    <header class="np-header">
      <a class="np-brand" href="/portal">
        <img src="/luci-static/bootstrap/logo.svg" alt="{{.Hostname}}" onerror="this.src='/luci-static/bootstrap/logo_48.png';this.onerror=null;">
        <span class="np-brand-text">
          <span class="np-brand-name">{{.Hostname}}</span>
          {{if .Description}}<span class="np-brand-desc">{{.Description}}</span>{{end}}
        </span>
      </a>
      <nav class="np-nav">
        <a href="/portal">Home</a>
        <a href="/portal/status">Status</a>
      </nav>
    </header>

    <section class="np-card cbi-section">
      <h2>Server Error {{if .StatusCode}}{{.StatusCode}}{{else}}500{{end}} — {{if .StatusText}}{{.StatusText}}{{else}}Internal Error{{end}}</h2>
      <div class="alert-message error">
        {{if .Error}}{{.Error}}{{else}}An internal server error occurred while processing your captive portal request.{{end}}
      </div>
      <div class="np-actions">
        <a class="cbi-button cbi-button-apply" href="/portal">Try Again</a>
      </div>
    </section>

    <footer class="np-footer">Powered by NetPilot on OpenWrt</footer>
  </div>
  <script defer src="/portal/theme/portal.js"></script>
</body>
</html>`

const templateReadmeTXT = `NetPilot Captive Portal Custom Theme Guide
==========================================

1. Edit index.html, login.html, status.html, register.html, 4xx.html, 5xx.html,
   portal.css, and portal.js (or add custom images/assets in this folder).
   See also the standalone theme repository: https://github.com/hrbozorg/netpilot-theme
2. OpenWrt native LuCI stylesheets & favicon are mounted at /luci-static/bootstrap/:
   - /luci-static/bootstrap/cascade.css
   - /luci-static/bootstrap/mobile.css
   - /luci-static/bootstrap/logo.svg
3. Key Go template variables & routes:
   - Router identity: {{.Hostname}}, {{.Description}} (loaded from OpenWrt /etc/config/system)
   - Banners:         {{if .Error}}...{{.Error}}...{{end}}, {{if .Success}}...{{.Success}}...{{end}}
   - Session state:   {{if .Authenticated}}, {{.Username}}, {{.ClientIP}}, {{.ClientMAC}},
                      {{.TrafficUsedMB}}, {{.TrafficLimitMB}}, {{.DownloadKbps}}, {{.UploadKbps}}
   - Actions:         POST /portal/login, POST /portal/guest, POST /portal/register, POST /portal/logout
   - Status & errors: /portal/status, 4xx.html ({{.StatusCode}}), 5xx.html ({{.StatusCode}})
4. Compress the files into theme.zip and upload in OpenWrt:
   Network -> NetPilot -> Guest & Portal Theme -> Upload theme.zip
`
