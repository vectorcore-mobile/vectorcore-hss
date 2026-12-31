package fivegc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// newCert writes a self-signed certificate for hss.example.org.
func newCert(t *testing.T) (cert, key string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"hss.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(t.TempDir(), "cert"), filepath.Join(t.TempDir(), "key")
	for path, b := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: der}, key: {Type: "PRIVATE KEY", Bytes: raw}} {
		if err := os.WriteFile(path, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

func TestWarn(t *testing.T) {
	cert, key := newCert(t)
	_, exposed := newCert(t)
	if err := os.Chmod(exposed, 0o644); err != nil {
		t.Fatal(err)
	}
	const id = "11111111-1111-4111-8111-111111111111"
	const noName, badName, badID, badKey = "TLS without 5gc.sbi.fqdn", "not valid for 5gc.sbi.fqdn", "not a UUID version 4", "can read a TLS key file"
	// All NFs with TLS, an NRF and the name of the certificate.
	good := func() *config.Config {
		c := &config.Config{}
		c.UDM = config.UDMConfig{Enabled: true, NRFAddress: "n", FQDN: "hss.example.org", TLSCertFile: cert, TLSKeyFile: key, NFInstanceID: id, UDRNFInstanceID: id}
		c.PCF = config.PCFConfig{Enabled: true, NRFAddress: "n", FQDN: "hss.example.org", TLSCertFile: cert, TLSKeyFile: key, NFInstanceID: id}
		c.AUSF = config.AUSFConfig{FQDN: "hss.example.org", TLSCertFile: cert, TLSKeyFile: key}
		c.AUSF.Enabled, c.AUSF.NRFAddress, c.AUSF.NFInstanceID = true, "n", id
		return c
	}
	name := func(c *config.Config, n string) { c.UDM.FQDN, c.PCF.FQDN, c.AUSF.FQDN = n, n, n }
	for what, tc := range map[string]struct {
		edit func(*config.Config)
		want []string
	}{
		"nothing wrong": {func(*config.Config) {}, nil},
		"no name":       {func(c *config.Config) { name(c, "") }, []string{noName}},
		"another name":  {func(c *config.Config) { name(c, "other.example.org") }, []string{badName}},
		"no TLS": {func(c *config.Config) {
			name(c, "")
			c.UDM.TLSCertFile, c.PCF.TLSCertFile, c.AUSF.TLSCertFile = "", "", ""
		}, nil},
		"no name, no NRF": {func(c *config.Config) {
			name(c, "")
			c.UDM.NRFAddress, c.PCF.NRFAddress, c.AUSF.NRFAddress = "", "", ""
		}, nil},
		"no IDs": {func(c *config.Config) {
			c.UDM.NFInstanceID, c.UDM.UDRNFInstanceID, c.PCF.NFInstanceID, c.AUSF.NFInstanceID = "", "", "", ""
		}, nil},
		"bad IDs": {func(c *config.Config) {
			c.UDM.NFInstanceID, c.UDM.UDRNFInstanceID, c.PCF.NFInstanceID, c.AUSF.NFInstanceID = "a", "b", "c", "d"
		},
			[]string{badID, badID, badID, badID}},
		"all disabled": {func(c *config.Config) {
			name(c, "")
			c.UDM.NFInstanceID, c.UDM.Enabled, c.PCF.Enabled, c.AUSF.Enabled = "a", false, false, false
		}, nil},
		"key others can read": {func(c *config.Config) { c.UDM.SBIClient.TLSKeyFile, c.AUSF.SBIClient.TLSKeyFile = exposed, exposed }, []string{badKey}},
	} {
		t.Run(what, func(t *testing.T) {
			c := good()
			tc.edit(c)
			core, logs := observer.New(zapcore.DebugLevel)
			Warn(c, zap.New(core))
			all := logs.All()
			if len(all) != len(tc.want) {
				t.Fatalf("got %v, want %q", all, tc.want)
			}
			for i, e := range all {
				if e.Level != zapcore.WarnLevel || !strings.Contains(e.Message, tc.want[i]) {
					t.Errorf("got %v, want %q", e, tc.want[i])
				}
			}
		})
	}
}
