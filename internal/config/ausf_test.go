package config

import (
	"strings"
	"testing"
	"time"
)

const ausfTestBase = `
hss:
  OriginHost: hss01.example.org
  OriginRealm: example.org
database:
  db_type: sqlite
  database: ":memory:"
`

func TestLoadAUSFDefaults(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, ausfTestBase+`
5gc:
  sbi:
    bind_port: 7780
    advertise_address: "192.0.2.10"
  udm:
    enabled: true
  ausf:
    enabled: true
    nf_instance_id: "ausf-id"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	a := cfg.AUSF
	if !a.Enabled || a.NFInstanceID != "ausf-id" || a.BindAddress != "::" || a.BindPort != 7780 || a.AdvertiseAddress != "192.0.2.10" {
		t.Errorf("AUSF did not get its own and the shared settings: %+v", a)
	}
	if a.AuthContextTTL != 30*time.Second || a.MaxAuthContexts != 10000 || a.SBIClient.Mode != "direct" {
		t.Errorf("AUSF defaults: %+v", a)
	}
}

// Without 5gc.ausf, or with it disabled, nothing changes; that includes the
// older top-level udm: and pcf: blocks.
func TestLoadAUSFDisabledKeepsLegacyConfig(t *testing.T) {
	legacy := ausfTestBase + `
udm:
  enabled: true
  bind_port: 7001
pcf:
  enabled: true
  bind_port: 7002
`
	for name, extra := range map[string]string{
		"no 5gc block": "",
		"disabled": `
5gc:
  ausf:
    enabled: false
    nrf_address: "http://192.0.2.1:7777"
    nf_instance_id: "ausf-id"
`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(writeTestConfig(t, legacy+extra))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !cfg.UDM.Enabled || cfg.UDM.BindPort != 7001 || !cfg.PCF.Enabled || cfg.PCF.BindPort != 7002 || cfg.AUSF.Enabled {
				t.Errorf("legacy settings changed: udm %+v pcf %+v ausf %+v", cfg.UDM, cfg.PCF, cfg.AUSF)
			}
		})
	}
}

func TestLoadAUSFRejects(t *testing.T) {
	for name, c := range map[string]struct{ yaml, want string }{
		"legacy udm":   {"udm:\n  enabled: true\n5gc:\n  ausf:\n    enabled: true\n", "5gc.udm"},
		"legacy pcf":   {"pcf:\n  enabled: true\n5gc:\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n", "5gc.pcf"},
		"no udm":       {"5gc:\n  ausf:\n    enabled: true\n", "needs a UDM"},
		"oauth2":       {"5gc:\n  sbi:\n    oauth2_enabled: true\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n", "nrf_address is required"},
		"tls":          {"5gc:\n  sbi:\n    tls_cert_file: c\n    tls_key_file: k\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n", "required with TLS"},
		"bad address":  {"5gc:\n  ausf:\n    enabled: true\n    udm_address: \"192.0.2.1:7777\"\n", "not an API root"},
		"bad plmn":     {"5gc:\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n    allowed_serving_plmns: [\"001-01\"]\n", "5 or 6 digits"},
		"negative ttl": {"5gc:\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n    auth_context_ttl: -1s\n", "negative"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeTestConfig(t, ausfTestBase+c.yaml))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %v, want one with %q", err, c.want)
			}
		})
	}
}

func TestLoadAUSFOAuth2(t *testing.T) {
	if _, err := Load(writeTestConfig(t, ausfTestBase+"\n5gc:\n  sbi:\n    oauth2_enabled: true\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n    nrf_address: \"http://192.0.2.9:7777\"\n")); err != nil {
		t.Error(err)
	}
}

func TestLoadAUSFDiscoversUDM(t *testing.T) {
	const nrf = "    nrf_address: \"http://192.0.2.9:7777\"\n"
	for yaml, want := range map[string]bool{
		"5gc:\n  ausf:\n    enabled: true\n" + nrf:                                                    true,
		"5gc:\n  sbi:\n    tls_cert_file: c\n    tls_key_file: k\n  ausf:\n    enabled: true\n" + nrf: true,
		"5gc:\n  ausf:\n    enabled: true\n    udm_address: \"http://192.0.2.1:7777\"\n" + nrf:        false,
		"5gc:\n  udm:\n    enabled: true\n  ausf:\n    enabled: true\n" + nrf:                         false,
	} {
		cfg, err := Load(writeTestConfig(t, ausfTestBase+"\n"+yaml))
		if err != nil || cfg.AUSF.DiscoverUDM != want {
			t.Errorf("%s: %v %v", yaml, cfg != nil && cfg.AUSF.DiscoverUDM, err)
		}
	}
}

func TestLoadAUSFExternalUDM(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, ausfTestBase+`
5gc:
  ausf:
    enabled: true
    udm_address: "https://udm.example.org:7777/"
    allowed_serving_plmns: ["00101", "001001"]
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.AUSF.UDMAddress != "https://udm.example.org:7777" || cfg.UDM.Enabled || cfg.PCF.Enabled {
		t.Errorf("udm_address %q, UDM %v, PCF %v", cfg.AUSF.UDMAddress, cfg.UDM.Enabled, cfg.PCF.Enabled)
	}
}
