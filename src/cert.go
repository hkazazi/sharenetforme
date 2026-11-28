package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The self-signed certificate is used twice: as the TLS identity of the Trojan
// listener and as the certificate of the HTTPS subscription endpoint. Clients
// connect with "allow insecure" (skip certificate verification); the same cert
// can be installed as a trusted root on this PC via the UI button.
var (
	certMu   sync.Mutex
	certObj  *tls.Certificate
	certSans string
)

func certDir() string { return filepath.Dir(resolveConfigPath()) }

func certPath() string { return filepath.Join(certDir(), "sharenet-cert.pem") }

func keyPath() string { return filepath.Join(certDir(), "sharenet-key.pem") }

// localSANs returns every address the certificate should be valid for.
func localSANs() ([]net.IP, []string) {
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	// Only real LAN addresses go into the certificate: VPN and virtual adapters
	// come and go, and regenerating the certificate would break trust every time.
	for _, i := range listInterfaces() {
		if i.Kind != "lan" {
			continue
		}
		if ip := net.ParseIP(i.IP); ip != nil {
			ips = append(ips, ip)
		}
	}
	host, _ := os.Hostname()
	dns := []string{"localhost", "sharenet.local"}
	if host != "" {
		dns = append(dns, strings.ToLower(host))
	}
	return ips, dns
}

func sansKey(ips []net.IP, dns []string) string {
	var b strings.Builder
	for _, ip := range ips {
		b.WriteString(ip.String())
		b.WriteByte(',')
	}
	for _, d := range dns {
		b.WriteString(d)
		b.WriteByte(',')
	}
	return b.String()
}

func generateCert(ips []net.IP, dns []string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	// A self-signed CA/leaf hybrid: Windows and Android accept it as a root when
	// the user installs it, while servers still present it as their own cert.
	tpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ShareNet", Organization: []string{"ShareNet"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	dir := certDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath(), certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath(), keyPEM, 0o600)
}

// ensureCert loads the certificate, regenerating it when it is missing, broken
// or does not cover the current LAN addresses.
func ensureCert() (*tls.Certificate, error) {
	certMu.Lock()
	defer certMu.Unlock()

	ips, dns := localSANs()
	want := sansKey(ips, dns)
	if certObj != nil && certSans == want {
		return certObj, nil
	}

	if _, err := os.Stat(certPath()); err == nil {
		if c, err := tls.LoadX509KeyPair(certPath(), keyPath()); err == nil {
			if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && coversAll(leaf, ips) {
				c.Leaf = leaf
				certObj, certSans = &c, want
				return certObj, nil
			}
		}
	}

	if err := generateCert(ips, dns); err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(certPath(), keyPath())
	if err != nil {
		return nil, err
	}
	if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
		c.Leaf = leaf
	}
	certObj, certSans = &c, want
	return certObj, nil
}

func coversAll(leaf *x509.Certificate, ips []net.IP) bool {
	for _, want := range ips {
		found := false
		for _, have := range leaf.IPAddresses {
			if have.Equal(want) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// serverTLSConfig is shared by the Trojan listener and the HTTPS subscription.
func serverTLSConfig() (*tls.Config, error) {
	c, err := ensureCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*c},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func certInfo() string {
	c, err := ensureCert()
	if err != nil || c.Leaf == nil {
		return ""
	}
	return fmt.Sprintf("%s (تا %s)", c.Leaf.Subject.CommonName, c.Leaf.NotAfter.Format("2006-01-02"))
}
