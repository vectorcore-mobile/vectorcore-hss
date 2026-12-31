package fivegc

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/ausf"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/pcf"
	"github.com/svinson1121/vectorcore-hss/internal/udm"
)

// The NF types of TS 29.510 §6.1.6.3.3 that may use each service.
var wantConsumers = map[string]string{
	"nudm-ueau":                "AUSF",
	"nudm-sdm":                 "AMF SMF SMSF GMLC NEF 5G_DDNMF NWDAF DCCF AF HSS PKMF PANF TSCTSF",
	"nudm-uecm":                "AMF SMF SMSF NWDAF NEF NSSAAF DCCF HSS GMLC SMS_GMSC",
	"nudr-dr":                  "UDM PCF NEF",
	"nausf-auth":               "AMF UDM",
	"npcf-am-policy-control":   "AMF",
	"npcf-smpolicycontrol":     "SMF",
	"npcf-policyauthorization": "AF PCSCF NEF TSCTSF PCF",
}

const allNFTypes = "NRF UDM AMF SMF AUSF NEF PCF SMSF NSSF UDR LMF GMLC 5G_EIR SEPP UPF N3IWF AF UDSF BSF CHF NWDAF PCSCF CBCF HSS " +
	"UCMF SOR_AF SPAF MME SCSAS SCEF NSSAAF ICSCF SCSCF DRA IMS_AS AANF 5G_DDNMF NSACF MFAF EASDF DCCF MB_SMF TSCTSF ADRF " +
	"GBA_BSF CEF MB_UPF NSWOF PKMF MNPF SMS_GMSC SMS_IWMSC MBSF MBSTF PANF IP_SM_GW SMS_ROUTER"

func requestAs(t *testing.T, r http.Handler, method, path string, types ...string) int {
	t.Helper()
	value, err := asn1.Marshal(types)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 34}, Value: value}}}
	req := httptest.NewRequest(method, path, nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec.Code
}

// Every route of every service refuses a certificate of the wrong type before
// it does anything else, and each service takes exactly the types above.
func TestEveryServiceRouteChecksTheCertificate(t *testing.T) {
	log := zap.NewNop()
	var ausfCfg config.AUSFConfig
	ausfCfg.BindPort, ausfCfg.MCC, ausfCfg.MNC = 7777, "001", "01"
	a, err := ausf.New(ausfCfg, log)
	if err != nil {
		t.Fatal(err)
	}
	r := New(Listener{}, log, udm.New(config.UDMConfig{}, nil, log), pcf.New(config.PCFConfig{}, nil, log), a).router()

	param := regexp.MustCompile(`\{[^}]*\}`)
	seen, routes := map[string]string{}, 0
	err = chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if route == "/health" {
			return nil
		}
		routes++
		path := param.ReplaceAllString(strings.ReplaceAll(route, "/*/", "/"), "x")
		part := strings.Split(path, "/")
		if wantConsumers[part[1]] == "" {
			t.Errorf("%s %s: no list for %s", method, route, part[1])
		}
		seen[part[1]] = "/" + part[1] + "/" + part[2]
		if code := requestAs(t, r, method, path, "UPF"); code != http.StatusForbidden {
			t.Errorf("%s %s: %d with the certificate of a UPF", method, path, code)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != len(wantConsumers) || routes < 40 {
		t.Errorf("%d routes of %v", routes, seen)
	}
	// 501 is the answer after the check to a method that no API has.
	for service, base := range seen {
		allowed := append(strings.Fields(wantConsumers[service]), "SCP")
		for _, nf := range append(strings.Fields(allNFTypes), "SCP") {
			want := http.StatusForbidden
			if slices.Contains(allowed, nf) {
				want = http.StatusNotImplemented
			}
			if code := requestAs(t, r, "TRACE", base+"/x", nf); code != want {
				t.Errorf("%s as %s: %d, want %d", service, nf, code, want)
			}
		}
	}
}

// A bad CA file stops each of the three servers, before they register.
func TestStartFailsWithBadClientCA(t *testing.T) {
	cert, key := newCert(t)
	ca := filepath.Join(t.TempDir(), "none.pem")
	log := zap.NewNop()
	u := config.UDMConfig{BindAddress: "127.0.0.1", TLSCertFile: cert, TLSKeyFile: key, TLSClientCAFile: ca}
	p := config.PCFConfig{BindAddress: "127.0.0.1", TLSCertFile: cert, TLSKeyFile: key, TLSClientCAFile: ca}
	for name, start := range map[string]func() error{
		"5gc": New(Listener{BindAddress: "127.0.0.1", TLSCertFile: cert, TLSKeyFile: key, TLSClientCAFile: ca}, log).Start,
		"udm": udm.New(u, nil, log).Start,
		"pcf": pcf.New(p, nil, log).Start,
	} {
		if err := start(); err == nil || !strings.Contains(err.Error(), "tls_client_ca_file") {
			t.Errorf("%s: %v", name, err)
		}
	}
	other := p
	other.TLSClientCAFile = "x"
	if !Compatible(u, p) || Compatible(u, other) {
		t.Error("a shared listener needs the same CA file")
	}
}
