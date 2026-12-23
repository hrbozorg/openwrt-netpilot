package certs

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var safeDomainRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

type CertStatus struct {
	Present   bool   `json:"present"`
	Subject   string `json:"subject"`
	Issuer    string `json:"issuer"`
	NotAfter  string `json:"not_after"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	AcmeReady bool   `json:"acme_ready"`
}

type ACMERequest struct {
	Provider string `json:"provider"` // cloudflare, arvancloud, route53, digitalocean, duckdns, http
	Domain   string `json:"domain"`
	Email    string `json:"email"`
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id"`
}

type Manager struct {
	Dir string
}

func NewManager(dir string) *Manager {
	if dir == "" {
		dir = "/etc/netpilot/certs"
	}
	return &Manager{Dir: dir}
}

func (m *Manager) CertPath() string { return filepath.Join(m.Dir, "portal.crt") }
func (m *Manager) KeyPath() string  { return filepath.Join(m.Dir, "portal.key") }

func findAcmeBin() string {
	if p, err := exec.LookPath("acme.sh"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/lib/acme/client/acme.sh", "/usr/lib/acme/acme.sh"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func (m *Manager) Status() CertStatus {
	st := CertStatus{
		CertPath:  m.CertPath(),
		KeyPath:   m.KeyPath(),
		AcmeReady: findAcmeBin() != "",
	}
	raw, err := os.ReadFile(m.CertPath())
	if err != nil {
		return st
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return st
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return st
	}
	st.Present = true
	st.Subject = cert.Subject.CommonName
	st.Issuer = cert.Issuer.CommonName
	st.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
	return st
}

func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(m.CertPath(), m.KeyPath())
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

func (m *Manager) SaveCustom(certPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if err := os.MkdirAll(m.Dir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(m.CertPath(), []byte(certPEM), 0644); err != nil {
		return err
	}
	return os.WriteFile(m.KeyPath(), []byte(keyPEM), 0600)
}

func (m *Manager) IssueACME(req ACMERequest) (string, error) {
	req.Domain = strings.TrimSpace(req.Domain)
	if req.Domain == "" {
		return "", fmt.Errorf("domain is required")
	}
	if strings.HasPrefix(req.Domain, "-") || !safeDomainRe.MatchString(req.Domain) {
		return "", fmt.Errorf("invalid domain name")
	}
	if err := os.MkdirAll(m.Dir, 0700); err != nil {
		return "", err
	}

	acmeBin := findAcmeBin()
	if acmeBin == "" {
		return "", fmt.Errorf("acme.sh not found (install OpenWrt package 'acme-acmesh' and 'acme-acmesh-dnsapi')")
	}

	args := []string{"--issue", "-d", req.Domain}
	env := os.Environ()

	switch req.Provider {
	case "cloudflare":
		args = append(args, "--dns", "dns_cf")
		env = append(env, "CF_Token="+req.APIToken)
		if req.ZoneID != "" {
			env = append(env, "CF_Zone_ID="+req.ZoneID)
		}
	case "arvancloud":
		args = append(args, "--dns", "dns_arvan")
		token := strings.TrimSpace(strings.TrimPrefix(req.APIToken, "Apikey "))
		env = append(env, "Arvan_Token="+token)
	case "route53":
		args = append(args, "--dns", "dns_aws")
		env = append(env, "AWS_ACCESS_KEY_ID="+req.ZoneID, "AWS_SECRET_ACCESS_KEY="+req.APIToken)
	case "digitalocean":
		args = append(args, "--dns", "dns_dgon")
		env = append(env, "DO_API_KEY="+req.APIToken)
	case "duckdns":
		args = append(args, "--dns", "dns_duckdns")
		env = append(env, "DuckDNS_Token="+req.APIToken)
	default:
		args = append(args, "--standalone")
	}
	if req.Email != "" {
		args = append(args, "--accountemail", req.Email)
	}

	cmd := exec.Command(acmeBin, args...)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("acme issue failed: %w", err)
	}

	inst := exec.Command(acmeBin, "--install-cert", "-d", req.Domain,
		"--fullchain-file", m.CertPath(),
		"--key-file", m.KeyPath())
	inst.Env = env
	var instOut bytes.Buffer
	inst.Stdout = &instOut
	inst.Stderr = &instOut
	if err := inst.Run(); err != nil {
		return out.String() + "\n" + instOut.String(), fmt.Errorf("acme install-cert failed: %w", err)
	}
	return out.String() + "\n" + instOut.String(), nil
}
