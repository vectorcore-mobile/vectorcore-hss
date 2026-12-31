package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDSNSqliteAddsBusyTimeoutAndWAL(t *testing.T) {
	d := DatabaseConfig{Type: "sqlite", Database: "/opt/vectorcore/hss.db"}
	dsn, err := d.DSN()
	if err != nil {
		t.Fatalf("DSN() error: %v", err)
	}
	if !strings.Contains(dsn, "_busy_timeout=5000") {
		t.Errorf("DSN() = %q, want it to contain _busy_timeout=5000", dsn)
	}
	if !strings.Contains(dsn, "_journal_mode=WAL") {
		t.Errorf("DSN() = %q, want it to contain _journal_mode=WAL", dsn)
	}
	if !strings.Contains(dsn, "_txlock=immediate") {
		t.Errorf("DSN() = %q, want it to contain _txlock=immediate", dsn)
	}
}

func TestDSNSqliteAppendsToExistingQueryParams(t *testing.T) {
	d := DatabaseConfig{Type: "sqlite", Database: "file:test?mode=memory&cache=shared"}
	dsn, err := d.DSN()
	if err != nil {
		t.Fatalf("DSN() error: %v", err)
	}
	if !strings.Contains(dsn, "mode=memory") || !strings.Contains(dsn, "cache=shared") {
		t.Errorf("DSN() = %q, want original query params preserved", dsn)
	}
	if !strings.Contains(dsn, "_busy_timeout=5000") || !strings.Contains(dsn, "_journal_mode=WAL") || !strings.Contains(dsn, "_txlock=immediate") {
		t.Errorf("DSN() = %q, want busy_timeout/journal_mode/txlock appended", dsn)
	}
	if strings.Count(dsn, "?") != 1 {
		t.Errorf("DSN() = %q, want exactly one '?' (rest joined with '&')", dsn)
	}
}

func TestDSNSqliteRespectsExplicitPragmas(t *testing.T) {
	d := DatabaseConfig{Type: "sqlite", Database: "file:test?_busy_timeout=1000"}
	dsn, err := d.DSN()
	if err != nil {
		t.Fatalf("DSN() error: %v", err)
	}
	if dsn != d.Database {
		t.Errorf("DSN() = %q, want it left untouched when the operator already set a pragma, got %q", dsn, d.Database)
	}
}

func TestDSNPostgresIncludesConnectTimeout(t *testing.T) {
	d := DatabaseConfig{Type: "postgresql", Host: "db", Port: 5432, Username: "hss", Password: "hss", Database: "hss"}
	dsn, err := d.DSN()
	if err != nil {
		t.Fatalf("DSN() error: %v", err)
	}
	if !strings.Contains(dsn, "connect_timeout=5") {
		t.Errorf("DSN() = %q, want default connect_timeout=5", dsn)
	}

	d.ConnectTimeout = 10
	dsn, err = d.DSN()
	if err != nil {
		t.Fatalf("DSN() error: %v", err)
	}
	if !strings.Contains(dsn, "connect_timeout=10") {
		t.Errorf("DSN() = %q, want configured connect_timeout=10", dsn)
	}
}

func TestLoadNormalizesFiveGCConfig(t *testing.T) {
	cfgText := `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
5gc:
  sbi:
    bind_address: "::"
    advertise_address: "10.0.2.117"
    bind_port: 7777
    oauth2_enabled: true
    oauth2_bypass: false
    client:
      mode: scp
      scp_address: "http://127.0.0.200:7777/nscp-proxy/v1"
      reconnect_holdoff_time: 5s
  udm:
    enabled: true
    mcc: "311"
    mnc: "435"
    nrf_address: "http://127.0.0.10:7777"
    nf_instance_id: "udm-id"
    suci_decryption_keys:
      - key_id: 1
        scheme: 1
        key_file: /tmp/key.pem
  pcf:
    enabled: true
    mcc: "311"
    mnc: "435"
    nrf_address: "http://127.0.0.10:7777"
    nf_instance_id: "pcf-id"
`
	path := writeTestConfig(t, cfgText)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if !cfg.UDM.Enabled || !cfg.PCF.Enabled {
		t.Fatalf("expected UDM and PCF enabled, got %+v %+v", cfg.UDM, cfg.PCF)
	}
	if cfg.UDM.AdvertiseAddress != "10.0.2.117" || cfg.PCF.AdvertiseAddress != "10.0.2.117" {
		t.Fatalf("expected shared advertise address, got %q %q", cfg.UDM.AdvertiseAddress, cfg.PCF.AdvertiseAddress)
	}
	if cfg.UDM.BindPort != 7777 || cfg.PCF.BindPort != 7777 {
		t.Fatalf("expected shared bind port 7777, got %d %d", cfg.UDM.BindPort, cfg.PCF.BindPort)
	}
	if !cfg.UDM.OAuth2Enabled || cfg.UDM.OAuth2Bypass {
		t.Fatalf("expected shared OAuth settings on UDM, got %+v", cfg.UDM)
	}
	if cfg.PCF.SBIClient.Mode != "scp" {
		t.Fatalf("expected shared SBI client mode on PCF, got %+v", cfg.PCF.SBIClient)
	}
	if cfg.UDM.SBIClient.ReconnectHoldoffTime != 5*time.Second || cfg.PCF.SBIClient.ReconnectHoldoffTime != 5*time.Second {
		t.Fatalf("expected shared reconnect holdoff on UDM/PCF, got %v %v", cfg.UDM.SBIClient.ReconnectHoldoffTime, cfg.PCF.SBIClient.ReconnectHoldoffTime)
	}
	if len(cfg.UDM.SUCIDecryptionKeys) != 1 {
		t.Fatalf("expected SUCI decryption keys to normalize, got %+v", cfg.UDM.SUCIDecryptionKeys)
	}
}

func TestLoadDefaultsReconnectHoldoff(t *testing.T) {
	cfgText := `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
`
	path := writeTestConfig(t, cfgText)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.UDM.SBIClient.ReconnectHoldoffTime != 2*time.Second {
		t.Fatalf("expected default UDM reconnect holdoff 2s, got %v", cfg.UDM.SBIClient.ReconnectHoldoffTime)
	}
	if cfg.PCF.SBIClient.ReconnectHoldoffTime != 2*time.Second {
		t.Fatalf("expected default PCF reconnect holdoff 2s, got %v", cfg.PCF.SBIClient.ReconnectHoldoffTime)
	}
}

// pcrf.tft_handling is gone (audit 43); a file that still has it loads.
func TestLoadIgnoresRemovedTFTHandling(t *testing.T) {
	cfgText := `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
pcrf:
  tft_handling: flip-permit-in
`
	if _, err := Load(writeTestConfig(t, cfgText)); err != nil {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadKeepsLegacyHNetKeys(t *testing.T) {
	cfgText := `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
udm:
  enabled: true
  hnet_keys:
    - key_id: 1
      scheme: 1
      key_file: /tmp/key.pem
`
	path := writeTestConfig(t, cfgText)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cfg.UDM.SUCIDecryptionKeys) != 1 {
		t.Fatalf("expected legacy hnet_keys to map, got %+v", cfg.UDM.SUCIDecryptionKeys)
	}
}

func TestLoadValidatesDiameterDSCP(t *testing.T) {
	tests := []struct {
		name    string
		dscp    int
		wantErr bool
	}{
		{name: "default", dscp: 0},
		{name: "ef", dscp: 46},
		{name: "max", dscp: 63},
		{name: "negative", dscp: -1, wantErr: true},
		{name: "too high", dscp: 64, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfgText := `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
  DiameterDSCP: ` + strconv.Itoa(tt.dscp) + `
database:
  db_type: sqlite
  database: ":memory:"
`
			path := writeTestConfig(t, cfgText)
			_, err := Load(path)
			if tt.wantErr && err == nil {
				t.Fatal("expected Load() error")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("Load() error = %v", err)
			}
		})
	}
}

func writeTestConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

const s6cTestConfigBase = `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
`

func TestLoadDefaultsS6cAlertRetry(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, s6cTestConfigBase))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.S6c.AlertRetryInterval != 300 || cfg.S6c.AlertRetryMaxInterval != 3600 {
		t.Fatalf("S6c defaults = %+v, want interval 300, max 3600", cfg.S6c)
	}
}

func TestLoadS6cAlertRetryDisabled(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, s6cTestConfigBase+"s6c:\n  alert_retry_interval: 0\n"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.S6c.AlertRetryInterval != 0 {
		t.Fatalf("alert_retry_interval = %d, want 0 (disabled)", cfg.S6c.AlertRetryInterval)
	}
}

func TestLoadS6cAlertRetryMaxRaisedToInterval(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, s6cTestConfigBase+"s6c:\n  alert_retry_interval: 900\n  alert_retry_max_interval: 60\n"))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.S6c.AlertRetryMaxInterval != 900 {
		t.Fatalf("alert_retry_max_interval = %d, want raised to 900", cfg.S6c.AlertRetryMaxInterval)
	}
}

func TestLoadS6cAlertRetryRejectsNegative(t *testing.T) {
	if _, err := Load(writeTestConfig(t, s6cTestConfigBase+"s6c:\n  alert_retry_interval: -1\n")); err == nil {
		t.Fatal("Load() accepted negative s6c.alert_retry_interval")
	}
}

func TestLoadShMSISDNEncoding(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, want string
	}{
		{"default", "", MSISDNEncodingTBCD},
		{"empty", "sh:\n  msisdn_encoding: \"\"\n", MSISDNEncodingTBCD},
		{"tbcd", "sh:\n  msisdn_encoding: tbcd\n", MSISDNEncodingTBCD},
		{"legacy", "sh:\n  msisdn_encoding: legacy_prefixed\n", MSISDNEncodingLegacyPrefixed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeTestConfig(t, s6cTestConfigBase+tc.yaml))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if cfg.Sh.MSISDNEncoding != tc.want {
				t.Fatalf("sh.msisdn_encoding = %q, want %q", cfg.Sh.MSISDNEncoding, tc.want)
			}
		})
	}
}

func TestLoadShMSISDNEncodingRejectsUnknown(t *testing.T) {
	if _, err := Load(writeTestConfig(t, s6cTestConfigBase+"sh:\n  msisdn_encoding: bcd\n")); err == nil {
		t.Fatal("Load() accepted unknown sh.msisdn_encoding")
	}
}

func TestEmergencyAPNs(t *testing.T) {
	base := "hss:\n  OriginHost: hss01.example.org\n  OriginRealm: example.org\ndatabase:\n  db_type: sqlite\n  database: \":memory:\"\n"
	cfg, err := Load(writeTestConfig(t, base+"pcrf:\n  emergency_apns: [\"sos\", \"e911.mnc001.mcc001.gprs\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	for apn, want := range map[string]bool{"sos": true, "SOS": true, "sos.mnc001.mcc001.gprs": true, "e911": true, "ims": false, "so": false, "": false} {
		if got := cfg.PCRF.IsEmergencyAPN(apn); got != want {
			t.Errorf("IsEmergencyAPN(%q) = %v", apn, got)
		}
	}
	if cfg, err = Load(writeTestConfig(t, base)); err != nil || cfg.PCRF.IsEmergencyAPN("sos") || cfg.PCRF.IsEmergencyAPN("") {
		t.Errorf("no list: %v, %v", cfg, err)
	}
}

// The certificate as a client is not that of our own server, and all NFs get it.
func TestLoadSBIClientTLS(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, `
hss:
  OriginHost: hss.example.org
  OriginRealm: example.org
  MCC: "001"
  MNC: "01"
database:
  db_type: sqlite
5gc:
  sbi:
    client:
      tls_ca_file: ca.pem
      tls_cert_file: c.pem
      tls_key_file: c.key
  udm:
    enabled: true
  pcf:
    enabled: true
  ausf:
    enabled: true
`))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]SBIClientConfig{"UDM": cfg.UDM.SBIClient, "PCF": cfg.PCF.SBIClient, "AUSF": cfg.AUSF.SBIClient} {
		if c.TLSCAFile != "ca.pem" || c.TLSCertFile != "c.pem" || c.TLSKeyFile != "c.key" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if cfg.UDM.TLSCertFile != "" || cfg.PCF.TLSCertFile != "" || cfg.AUSF.TLSCertFile != "" {
		t.Error("the certificate of the client turned on TLS for the server")
	}
}

func TestLoadFQDNAndUDRInstanceID(t *testing.T) {
	load := func(fqdn string) (*Config, error) {
		return Load(writeTestConfig(t, `
hss:
  OriginHost: hss.example.org
  OriginRealm: example.org
  MCC: "001"
  MNC: "01"
database:
  db_type: sqlite
5gc:
  sbi:
    fqdn: "`+fqdn+`"
  udm:
    enabled: true
    udr_nf_instance_id: udr-id
  pcf:
    enabled: true
  ausf:
    enabled: true
`))
	}
	cfg, err := load("hss.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if n := "hss.example.org"; cfg.UDM.FQDN != n || cfg.PCF.FQDN != n || cfg.AUSF.FQDN != n || cfg.UDM.UDRNFInstanceID != "udr-id" {
		t.Errorf("%q %q %q %q", cfg.UDM.FQDN, cfg.PCF.FQDN, cfg.AUSF.FQDN, cfg.UDM.UDRNFInstanceID)
	}
	for _, bad := range []string{"192.0.2.1", "localhost", "https://hss.example.org", "hss.example.org:7777", "-a.example.org", strings.Repeat("a.", 126) + "org"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
