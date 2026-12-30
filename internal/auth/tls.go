package auth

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
	"sync"
	"time"
)

// HotReloadCertLoader caches a TLS certificate and reloads it automatically whenever
// certPath or keyPath mtime changes on disk, avoiding server restarts on cert renewal.
type HotReloadCertLoader struct {
	certPath string
	keyPath  string

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMtime time.Time
	keyMtime  time.Time
}

// NewHotReloadCertLoader validates and loads the initial TLS keypair from certPath and keyPath.
func NewHotReloadCertLoader(certPath, keyPath string) (*HotReloadCertLoader, error) {
	l := &HotReloadCertLoader{
		certPath: certPath,
		keyPath:  keyPath,
	}
	if _, err := l.reloadIfNeeded(); err != nil {
		return nil, err
	}
	return l, nil
}

// GetCertificate satisfies tls.Config.GetCertificate with cached mtime-based hot reload.
func (l *HotReloadCertLoader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return l.reloadIfNeeded()
}

func (l *HotReloadCertLoader) reloadIfNeeded() (*tls.Certificate, error) {
	cfi, err := os.Stat(l.certPath)
	if err != nil {
		return nil, fmt.Errorf("stat tls cert %s: %w", l.certPath, err)
	}
	kfi, err := os.Stat(l.keyPath)
	if err != nil {
		return nil, fmt.Errorf("stat tls key %s: %w", l.keyPath, err)
	}

	l.mu.RLock()
	cached := l.cert
	sameMtime := cached != nil && cfi.ModTime().Equal(l.certMtime) && kfi.ModTime().Equal(l.keyMtime)
	l.mu.RUnlock()
	if sameMtime {
		return cached, nil
	}

	pair, err := tls.LoadX509KeyPair(l.certPath, l.keyPath)
	if err != nil {
		return nil, fmt.Errorf("load tls keypair: %w", err)
	}

	l.mu.Lock()
	l.cert = &pair
	l.certMtime = cfi.ModTime()
	l.keyMtime = kfi.ModTime()
	l.mu.Unlock()
	return &pair, nil
}

// GenerateSelfSignedCertFiles generates an ECDSA P-256 self-signed TLS certificate and 0600 private key
// covering localhost, 127.0.0.1, ::1, and any extra DNS names or IP addresses.
func GenerateSelfSignedCertFiles(certPath, keyPath string, extraHosts ...string) error {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "lectern-worker-api"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	for _, h := range extraHosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600)
}
