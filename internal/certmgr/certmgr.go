// Package certmgr implements an embedded Root CA, TLS server certificate
// issuance, node trust certificates, revocation, and automatic renewal.
package certmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"meownet/internal/protocol"
)

const (
	caValidityDays     = 3650 // 10 years
	serverValidityDays = 90
	nodeValidityDays   = 30
	renewBeforeRatio   = 0.30 // renew when < 30% lifetime remains
)

// ErrCertNotFound indicates a requested certificate serial does not exist.
var ErrCertNotFound = errors.New("certificate not found")

// Manager owns the coordinator CA, TLS server certificate, and issued node certs.
type Manager struct {
	mu           sync.RWMutex
	dir          string
	commonName   string
	sans         []string
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	caCertPEM    []byte
	serverCert   *tls.Certificate
	serverInfo   protocol.CertInfo
	certs        map[string]*protocol.CertInfo
	onAuditEvent func(level, eventType, nodeID, msg string)
}

// Config configures the certificate manager.
type Config struct {
	Dir          string
	CommonName   string
	SANs         []string
	OnAuditEvent func(level, eventType, nodeID, msg string)
}

// New initializes or loads the CA and server TLS certificate from disk.
func New(cfg Config) (*Manager, error) {
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create cert dir: %w", err)
	}
	cn := cfg.CommonName
	if cn == "" {
		cn = "MeowNet Root Coordinator"
	}
	m := &Manager{
		dir:          cfg.Dir,
		commonName:   cn,
		sans:         cfg.SANs,
		certs:        make(map[string]*protocol.CertInfo),
		onAuditEvent: cfg.OnAuditEvent,
	}
	if err := m.loadRegistry(); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("load cert registry: %w", err)
	}
	if err := m.ensureCA(); err != nil {
		return nil, fmt.Errorf("ensure CA: %w", err)
	}
	if err := m.ensureServerCert(false); err != nil {
		return nil, fmt.Errorf("ensure server cert: %w", err)
	}
	if err := m.reconcileDuplicates(); err != nil {
		return nil, fmt.Errorf("reconcile certs: %w", err)
	}
	return m, nil
}

// GetTLSConfig returns a TLS configuration backed by the auto-renewing server certificate.
func (m *Manager) GetTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			m.mu.RLock()
			defer m.mu.RUnlock()
			return m.serverCert, nil
		},
	}
}

// CACertPEM returns the PEM-encoded Root CA certificate for nodes to trust.
func (m *Manager) CACertPEM() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return string(m.caCertPEM)
}

// ServerCertPath returns the filesystem path of the active server certificate PEM.
func (m *Manager) ServerCertPath() string {
	return filepath.Join(m.dir, "server.crt")
}

// CACertPath returns the filesystem path of the Root CA certificate PEM.
func (m *Manager) CACertPath() string {
	return filepath.Join(m.dir, "ca.crt")
}

// StartAutoRenew runs a background loop checking server certificate expiry and renewing automatically.
func (m *Manager) StartAutoRenew(stop <-chan struct{}, checkInterval time.Duration) {
	if checkInterval <= 0 {
		checkInterval = 6 * time.Hour
	}
	ticker := time.NewTicker(checkInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if m.NeedsServerRenewal() {
					if err := m.RenewServerCert(); err != nil {
						m.audit("critical", "cert_renew_failed", "", "auto-renewal failed: "+err.Error())
					}
				}
			}
		}
	}()
}

// NeedsServerRenewal reports whether the server certificate is near expiration.
func (m *Manager) NeedsServerRenewal() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.serverCert == nil || m.serverInfo.ExpiresAt.IsZero() {
		return true
	}
	total := m.serverInfo.ExpiresAt.Sub(m.serverInfo.IssuedAt)
	remaining := time.Until(m.serverInfo.ExpiresAt)
	return remaining <= time.Duration(float64(total)*renewBeforeRatio)
}

// RenewServerCert forces issuance of a fresh server TLS certificate and hot-reloads it.
func (m *Manager) RenewServerCert() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureServerCert(true); err != nil {
		return err
	}
	m.audit("info", "cert_renewed", "", fmt.Sprintf("server certificate renewed: serial=%s expires=%s",
		m.serverInfo.Serial, m.serverInfo.ExpiresAt.Format(time.RFC3339)))
	return nil
}

// IssueNodeCert signs a trust certificate for a node's ECDSA/Ed25519 public key.
func (m *Manager) IssueNodeCert(nodeID, displayName, pubKeyPEM string) (certPEM string, info protocol.CertInfo, err error) {
	block, _ := pem.Decode([]byte(pubKeyPEM))
	if block == nil {
		return "", protocol.CertInfo{}, errors.New("invalid public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "", protocol.CertInfo{}, fmt.Errorf("parse node public key: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	serial, err := randomSerial()
	if err != nil {
		return "", protocol.CertInfo{}, err
	}
	now := time.Now().UTC()
	expires := now.AddDate(0, 0, nodeValidityDays)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "node:" + nodeID,
			Organization: []string{"MeowNet Trust Network"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    expires,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{nodeID},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, pub, m.caKey)
	if err != nil {
		return "", protocol.CertInfo{}, fmt.Errorf("sign node cert: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	serialHex := hex.EncodeToString(serial.Bytes())

	rec := &protocol.CertInfo{
		Serial:    serialHex,
		Subject:   fmt.Sprintf("%s (%s)", displayName, nodeID),
		Kind:      "node",
		NodeID:    nodeID,
		IssuedAt:  now,
		ExpiresAt: expires,
	}
	m.revokeSupersededLocked("node", nodeID, serialHex)
	m.certs[serialHex] = rec
	if err := m.saveRegistry(); err != nil {
		return "", protocol.CertInfo{}, err
	}
	m.audit("info", "node_cert_issued", nodeID, "issued node trust cert serial="+serialHex)
	return string(pemBytes), *rec, nil
}

// Revoke marks a certificate serial as revoked.
func (m *Manager) Revoke(serial, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.certs[serial]
	if !ok {
		return ErrCertNotFound
	}
	rec.Revoked = true
	rec.RevokedAt = time.Now().UTC()
	rec.RevokeReason = reason
	if err := m.saveRegistry(); err != nil {
		return err
	}
	m.audit("warn", "cert_revoked", rec.NodeID, fmt.Sprintf("revoked cert serial=%s reason=%s", serial, reason))
	return nil
}

// ListCerts returns metadata for all certificates managed by the coordinator,
// ordered with active certificates first and newest issuance first.
func (m *Manager) ListCerts() []protocol.CertInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.CertInfo, 0, len(m.certs))
	for _, c := range m.certs {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Revoked != out[j].Revoked {
			return !out[i].Revoked
		}
		return out[i].IssuedAt.After(out[j].IssuedAt)
	})
	return out
}

// ServerStatus returns metadata for the currently active server certificate.
func (m *Manager) ServerStatus() protocol.CertInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.serverInfo
}

func (m *Manager) ensureCA() error {
	certPath := filepath.Join(m.dir, "ca.crt")
	keyPath := filepath.Join(m.dir, "ca.key")

	if certPEM, err := os.ReadFile(certPath); err == nil {
		if keyPEM, err := os.ReadFile(keyPath); err == nil {
			cb, _ := pem.Decode(certPEM)
			kb, _ := pem.Decode(keyPEM)
			if cb != nil && kb != nil {
				cert, err1 := x509.ParseCertificate(cb.Bytes)
				key, err2 := x509.ParseECPrivateKey(kb.Bytes)
				if err1 == nil && err2 == nil {
					m.caCert = cert
					m.caKey = key
					m.caCertPEM = certPEM
					serialHex := hex.EncodeToString(cert.SerialNumber.Bytes())
					if _, exists := m.certs[serialHex]; !exists {
						m.certs[serialHex] = &protocol.CertInfo{
							Serial:    serialHex,
							Subject:   cert.Subject.CommonName,
							Kind:      "ca",
							IssuedAt:  cert.NotBefore,
							ExpiresAt: cert.NotAfter,
						}
						_ = m.saveRegistry()
					}
					return nil
				}
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   m.commonName + " CA",
			Organization: []string{"MeowNet Trust Network"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(0, 0, caValidityDays),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}

	m.caCert = cert
	m.caKey = key
	m.caCertPEM = certPEM
	serialHex := hex.EncodeToString(serial.Bytes())
	m.certs[serialHex] = &protocol.CertInfo{
		Serial:    serialHex,
		Subject:   cert.Subject.CommonName,
		Kind:      "ca",
		IssuedAt:  now,
		ExpiresAt: tmpl.NotAfter,
	}
	return m.saveRegistry()
}

func (m *Manager) ensureServerCert(forceRenew bool) error {
	certPath := filepath.Join(m.dir, "server.crt")
	keyPath := filepath.Join(m.dir, "server.key")

	if !forceRenew {
		if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil {
				total := leaf.NotAfter.Sub(leaf.NotBefore)
				remaining := time.Until(leaf.NotAfter)
				if remaining > time.Duration(float64(total)*renewBeforeRatio) {
					m.serverCert = &pair
					serialHex := hex.EncodeToString(leaf.SerialNumber.Bytes())
					info := protocol.CertInfo{
						Serial:    serialHex,
						Subject:   leaf.Subject.CommonName,
						Kind:      "server",
						IssuedAt:  leaf.NotBefore,
						ExpiresAt: leaf.NotAfter,
					}
					if existing, ok := m.certs[serialHex]; ok {
						info.RenewCount = existing.RenewCount
					}
					m.serverInfo = info
					m.certs[serialHex] = &info
					return m.saveRegistry()
				}
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	expires := now.AddDate(0, 0, serverValidityDays)

	dnsNames := []string{"localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, s := range m.sans {
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
		} else if s != "" {
			dnsNames = append(dnsNames, s)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   m.commonName,
			Organization: []string{"MeowNet Trust Network"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    expires,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &key.PublicKey, m.caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}

	renewCount := 0
	if !m.serverInfo.IssuedAt.IsZero() {
		renewCount = m.serverInfo.RenewCount + 1
	}
	serialHex := hex.EncodeToString(serial.Bytes())
	info := protocol.CertInfo{
		Serial:     serialHex,
		Subject:    tmpl.Subject.CommonName,
		Kind:       "server",
		IssuedAt:   now,
		ExpiresAt:  expires,
		RenewCount: renewCount,
	}
	m.revokeSupersededLocked("server", "", serialHex)
	m.serverCert = &pair
	m.serverInfo = info
	m.certs[serialHex] = &info
	return m.saveRegistry()
}

func (m *Manager) revokeSupersededLocked(kind, nodeID, keepSerial string) int {
	now := time.Now().UTC()
	changed := 0
	for serial, rec := range m.certs {
		if serial == keepSerial || rec.Revoked || rec.Kind != kind {
			continue
		}
		if kind == "node" && rec.NodeID != nodeID {
			continue
		}
		rec.Revoked = true
		rec.RevokedAt = now
		rec.RevokeReason = "superseded"
		changed++
	}
	return changed
}

func (m *Manager) reconcileDuplicates() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	changed := m.revokeSupersededLocked("server", "", m.serverInfo.Serial)

	newestByNode := make(map[string]*protocol.CertInfo)
	for _, rec := range m.certs {
		if rec.Kind != "node" || rec.Revoked || rec.NodeID == "" {
			continue
		}
		prev, ok := newestByNode[rec.NodeID]
		if !ok || rec.IssuedAt.After(prev.IssuedAt) {
			newestByNode[rec.NodeID] = rec
		}
	}
	for nodeID, keep := range newestByNode {
		changed += m.revokeSupersededLocked("node", nodeID, keep.Serial)
	}
	if changed > 0 {
		m.audit("info", "certs_reconciled", "", fmt.Sprintf("superseded %d duplicate active certificate(s)", changed))
		return m.saveRegistry()
	}
	return nil
}

func (m *Manager) registryPath() string {
	return filepath.Join(m.dir, "registry.json")
}

func (m *Manager) loadRegistry() error {
	data, err := os.ReadFile(m.registryPath())
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &m.certs)
}

func (m *Manager) saveRegistry() error {
	data, err := json.MarshalIndent(m.certs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.registryPath(), data, 0o600)
}

func (m *Manager) audit(level, eventType, nodeID, msg string) {
	if m.onAuditEvent != nil {
		m.onAuditEvent(level, eventType, nodeID, msg)
	}
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}
