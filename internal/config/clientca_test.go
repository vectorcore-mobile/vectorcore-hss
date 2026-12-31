package config

import (
	"strings"
	"testing"
)

func TestLoadClientCA(t *testing.T) {
	const tls = "5gc:\n  sbi:\n    bind_port: 7777\n    fqdn: hss.example.org\n    tls_cert_file: c\n    tls_key_file: k\n    tls_client_ca_file: ca.pem\n"
	const client = "    client:\n      tls_cert_file: cc\n      tls_key_file: ck\n"
	const nfs = "  udm:\n    enabled: true\n  pcf:\n    enabled: true\n"
	ausf := func(address string) string { return "  ausf:\n    enabled: true\n    udm_address: " + address + "\n" }
	const needsTLS, needsClient = "needs tls_cert_file", "needs 5gc.sbi.client.tls_cert_file"
	for name, c := range map[string]struct{ yaml, want string }{
		"no ausf":            {tls + nfs, ""},
		"with certificate":   {tls + client + nfs + ausf("https://hss.example.org:7777"), ""},
		"udm elsewhere":      {tls + nfs + ausf("https://udm.example.org:7777"), ""},
		"through an scp":     {tls + "    client:\n      mode: scp\n      scp_address: http://192.0.2.1:7777\n" + nfs + ausf("https://hss.example.org:7777"), ""},
		"none for own ausf":  {tls + nfs + ausf("https://HSS.example.org.:7777"), needsClient},
		"no tls":             {"5gc:\n  sbi:\n    tls_client_ca_file: ca.pem\n" + nfs, needsTLS},
		"no key":             {"5gc:\n  sbi:\n    tls_cert_file: c\n    tls_client_ca_file: ca.pem\n" + nfs, needsTLS},
		"legacy udm":         {"udm:\n  enabled: true\n  tls_client_ca_file: ca.pem\n", needsTLS},
		"legacy pcf":         {"pcf:\n  enabled: true\n  tls_client_ca_file: ca.pem\n", needsTLS},
		"legacy pcf, tls":    {"pcf:\n  enabled: true\n  tls_cert_file: c\n  tls_key_file: k\n  tls_client_ca_file: ca.pem\n", ""},
		"disabled legacy nf": {"pcf:\n  tls_client_ca_file: ca.pem\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(writeTestConfig(t, ausfTestBase+c.yaml))
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("error %v, want one with %q", err, c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for nf, on := range map[string]bool{cfg.UDM.TLSClientCAFile: cfg.UDM.Enabled, cfg.PCF.TLSClientCAFile: cfg.PCF.Enabled, cfg.AUSF.TLSClientCAFile: cfg.AUSF.Enabled} {
				if on && nf != "ca.pem" {
					t.Errorf("CA file %q", nf)
				}
			}
		})
	}
}
