package sbi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"syscall"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// clientTLS returns the TLS setup of outbound requests. TS 33.501 §13.1.0: "All
// network functions shall support mutually authenticated TLS and HTTPS [...]
// Network functions shall support both server-side and client-side
// certificates."
func clientTLS(cfg config.SBIClientConfig) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSCAFile != "" {
		pool, err := loadCAs(cfg.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("sbi: client tls_ca_file: %w", err)
		}
		c.RootCAs = pool
	}
	if cfg.TLSCertFile == "" && cfg.TLSKeyFile == "" {
		return c, nil
	}
	if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
		return nil, fmt.Errorf("sbi: client tls_cert_file and tls_key_file must be set together")
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("sbi: client tls_cert_file and tls_key_file: %w", err)
	}
	c.Certificates = []tls.Certificate{cert}
	return c, nil
}

// loadCAs reads one or more certificates. Unlike AppendCertsFromPEM it does not
// skip one that is damaged: the NFs of that CA would be refused later, without
// a hint why.
func loadCAs(path string) (*x509.CertPool, error) {
	rest, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blocks := bytes.Count(rest, []byte("-----BEGIN "))
	pool, n := x509.NewCertPool(), 0
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: has a %q, want only certificates", path, b.Type)
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 || n != blocks { // pem.Decode skips a damaged block
		return nil, fmt.Errorf("%s: %d of %d PEM blocks can be read, want at least one and all", path, n, blocks)
	}
	return pool, nil
}

// KeyFileExposed reports whether other users can read a private key file, and
// its mode. If the file belongs to another user, such as root, its group is how
// we may read it, so only "others" count then.
func KeyFileExposed(path string) (os.FileMode, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false // reported where the file is used
	}
	bad := os.FileMode(0o044)
	if s, ok := info.Sys().(*syscall.Stat_t); ok && int(s.Uid) != os.Geteuid() {
		bad = 0o004
	}
	mode := info.Mode().Perm()
	return mode, mode&bad != 0
}
