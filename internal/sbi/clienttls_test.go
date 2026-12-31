package sbi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

func mustClient(cfg config.SBIClientConfig) *Client {
	c, err := NewClient(cfg)
	if err != nil {
		panic(err)
	}
	return c
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCA(t *testing.T, name string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// issue returns a certificate for localhost and its key, both PEM. ext are more
// extensions.
func (ca testCA) issue(t *testing.T, usage x509.ExtKeyUsage, ext ...pkix.Extension) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "nf"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, ExtraExtensions: ext,
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
}

// newTLSNRF answers a registration over TLS. With clients it wants a
// certificate of that CA. The URL has the name, not the address.
func newTLSNRF(t *testing.T, ca testCA, clients *testCA) string {
	t.Helper()
	certPEM, keyPEM := ca.issue(t, x509.ExtKeyUsageServerAuth)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "localhost" { // TS 33.501 §13.1.0: SNI
			t.Errorf("SNI %q", r.TLS.ServerName)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = zap.NewStdLog(zap.NewNop())
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if clients != nil {
		srv.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		srv.TLS.ClientCAs = x509.NewCertPool()
		srv.TLS.ClientCAs.AddCert(clients.cert)
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
}

func TestClientTLS(t *testing.T) {
	core, other := newTestCA(t, "core"), newTestCA(t, "other")
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	coreCA, otherCA := file("core.pem", core.pem), file("other.pem", other.pem)
	both := file("both.pem", other.pem+"\n"+core.pem)
	c, k := core.issue(t, x509.ExtKeyUsageClientAuth)
	cert, key := file("c.pem", c), file("c.key", k)
	c, k = other.issue(t, x509.ExtKeyUsageClientAuth)
	otherCert, otherKey := file("o.pem", c), file("o.key", k)

	open, mutual := newTLSNRF(t, core, nil), newTLSNRF(t, core, &core)
	for name, tc := range map[string]struct {
		nrf  string
		cfg  config.SBIClientConfig
		want bool
	}{
		"system CAs do not know the core":        {open, config.SBIClientConfig{}, false},
		"CA of the core":                         {open, config.SBIClientConfig{TLSCAFile: coreCA}, true},
		"another CA":                             {open, config.SBIClientConfig{TLSCAFile: otherCA}, false},
		"two CAs, the core is the second":        {open, config.SBIClientConfig{TLSCAFile: both}, true},
		"certificate not asked for":              {open, config.SBIClientConfig{TLSCAFile: coreCA, TLSCertFile: cert, TLSKeyFile: key}, true},
		"certificate wanted, none":               {mutual, config.SBIClientConfig{TLSCAFile: coreCA}, false},
		"certificate wanted":                     {mutual, config.SBIClientConfig{TLSCAFile: coreCA, TLSCertFile: cert, TLSKeyFile: key}, true},
		"certificate wanted, that of another CA": {mutual, config.SBIClientConfig{TLSCAFile: coreCA, TLSCertFile: otherCert, TLSKeyFile: otherKey}, false},
		"certificate, but the CA is unknown":     {mutual, config.SBIClientConfig{TLSCertFile: cert, TLSKeyFile: key}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewNRFRegistrar("udm", tc.nrf, "id-1", NFProfile{NFInstanceID: "id-1", NFType: "UDM"}, zap.NewNop(), nil, mustClient(tc.cfg))
			if err := r.Register(); (err == nil) != tc.want {
				t.Errorf("registered: %v, want %v (%v)", err == nil, tc.want, err)
			}
		})
	}

	damaged := strings.Replace(core.pem, "-----END CERTIFICATE-----", "", 1)
	for name, tc := range map[string]struct {
		cfg  config.SBIClientConfig
		want string
	}{
		"no CA file":            {config.SBIClientConfig{TLSCAFile: filepath.Join(dir, "none")}, "tls_ca_file"},
		"empty CA file":         {config.SBIClientConfig{TLSCAFile: file("empty", "")}, "0 of 0"},
		"second CA damaged":     {config.SBIClientConfig{TLSCAFile: file("damaged", core.pem+damaged)}, "1 of 2"},
		"key in the CA file":    {config.SBIClientConfig{TLSCAFile: key}, "want only certificates"},
		"certificate, no key":   {config.SBIClientConfig{TLSCertFile: cert}, "set together"},
		"key, no certificate":   {config.SBIClientConfig{TLSKeyFile: key}, "set together"},
		"key of another one":    {config.SBIClientConfig{TLSCertFile: cert, TLSKeyFile: otherKey}, "does not match"},
		"certificate not there": {config.SBIClientConfig{TLSCertFile: filepath.Join(dir, "none"), TLSKeyFile: key}, "tls_cert_file"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewClient(tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestKeyFileExposed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o640: true, 0o604: true, 0o644: true} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if got, exposed := KeyFileExposed(path); got != mode || exposed != want {
			t.Errorf("%04o: %04o %v, want %v", mode, got, exposed, want)
		}
	}
	if _, exposed := KeyFileExposed(path + "x"); exposed {
		t.Error("a missing file is exposed")
	}
}
