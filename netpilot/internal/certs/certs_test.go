package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func generateTestCertPair(t *testing.T, cn string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func TestSaveCustomStatusGetCertificateAndACMEValidation(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	if st := mgr.Status(); st.Present {
		t.Fatalf("expected Present=false before saving cert")
	}
	if err := mgr.SaveCustom("bad-cert", "bad-key"); err == nil {
		t.Fatalf("expected error on invalid PEM pair")
	}

	certPEM, keyPEM := generateTestCertPair(t, "portal.local")
	if err := mgr.SaveCustom(certPEM, keyPEM); err != nil {
		t.Fatalf("SaveCustom valid failed: %v", err)
	}
	st := mgr.Status()
	if !st.Present || st.Subject != "portal.local" || st.NotAfter == "" {
		t.Fatalf("unexpected cert status: %+v", st)
	}
	tlscert, err := mgr.GetCertificate(nil)
	if err != nil || len(tlscert.Certificate) == 0 {
		t.Fatalf("GetCertificate failed: err=%v cert=%+v", err, tlscert)
	}

	for _, bad := range []string{"", "-flag", "evil.com;rm -rf /", "a b.com"} {
		if _, err := mgr.IssueACME(ACMERequest{Domain: bad}); err == nil {
			t.Fatalf("expected domain validation error for %q", bad)
		} else if bad != "" && !strings.Contains(err.Error(), "invalid domain") {
			t.Fatalf("expected invalid domain error for %q, got %v", bad, err)
		}
	}
}
