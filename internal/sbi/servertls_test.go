package sbi

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// nfTypes encodes the extension of RFC 9310 by hand, as SEQUENCE of IA5String.
func nfTypes(types ...string) pkix.Extension {
	var body []byte
	for _, t := range types {
		body = append(append(body, 0x16, byte(len(t))), t...)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 34}, Value: append([]byte{0x30, byte(len(body))}, body...)}
}

func TestServerTLSClientCertificates(t *testing.T) {
	core, other := newTestCA(t, "core"), newTestCA(t, "other")
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	coreCA, bothCA := file("core.pem", core.pem), file("both.pem", other.pem+core.pem)
	c, k := core.issue(t, x509.ExtKeyUsageServerAuth)
	cert, key := file("s.pem", c), file("s.key", k)

	// serve has the routes of one service and /health.
	serve := func(clientCA string) (string, *observer.ObservedLogs) {
		cfg, err := ServerTLS(cert, key, clientCA)
		if err != nil {
			t.Fatal(err)
		}
		core, logs := observer.New(zapcore.WarnLevel)
		tokens, err := NewTokenCheck(true, false, "", "id", zap.NewNop(), "UDM") // refuses all: 401
		if err != nil {
			t.Fatal(err)
		}
		r := chi.NewRouter()
		ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
		MountAPI(r, zap.New(core), "/nudm-ueau/v1", "", []string{"GET"}, func(r chi.Router) {
			r.Get("/x", ok)
			r.Get("/token", tokens.Require("nudm-ueau", zap.NewNop(), http.HandlerFunc(ok)).ServeHTTP)
		})
		r.Get("/health", ok)
		srv := httptest.NewUnstartedServer(r)
		srv.EnableHTTP2 = true
		srv.Config.ErrorLog = zap.NewStdLog(zap.NewNop())
		srv.TLS = cfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), logs
	}
	off, offLogs := serve("")
	on, onLogs := serve(coreCA)
	two, _ := serve(bothCA)

	auth := x509.ExtKeyUsageClientAuth
	damaged := pkix.Extension{Id: idPeNFTypes, Value: []byte{0x30, 0x7f, 0x16}}
	// client returns nil for no certificate.
	client := func(name string, ca *testCA, usage x509.ExtKeyUsage, ext ...pkix.Extension) *Client {
		cfg := config.SBIClientConfig{TLSCAFile: coreCA}
		if ca != nil {
			c, k := ca.issue(t, usage, ext...)
			cfg.TLSCertFile, cfg.TLSKeyFile = file(name+".pem", c), file(name+".key", k)
		}
		return mustClient(cfg)
	}
	const refused = 0 // no connection
	for name, tc := range map[string]struct {
		client                      *Client
		off, on, two, token, health int
	}{
		"no certificate":     {client("a", nil, 0), 204, refused, refused, refused, refused},
		"another CA":         {client("b", &other, auth, nfTypes("AUSF")), 204, refused, 204, refused, refused},
		"for servers only":   {client("c", &core, x509.ExtKeyUsageServerAuth, nfTypes("AUSF")), 204, refused, refused, refused, refused},
		"allowed type":       {client("d", &core, auth, nfTypes("AUSF")), 204, 204, 204, 401, 204},
		"one of several":     {client("e", &core, auth, nfTypes("PCF", "AUSF")), 204, 204, 204, 401, 204},
		"SCP":                {client("f", &core, auth, nfTypes("SCP")), 204, 204, 204, 401, 204},
		"wrong type":         {client("g", &core, auth, nfTypes("AMF")), 204, 403, 403, 403, 204},
		"no types":           {client("h", &core, auth), 204, 403, 403, 403, 204},
		"empty list":         {client("i", &core, auth, nfTypes()), 204, 403, 403, 403, 204},
		"damaged extension":  {client("j", &core, auth, damaged), 204, 403, 403, 403, 204},
		"type in lower case": {client("k", &core, auth, nfTypes("ausf")), 204, 403, 403, 403, 204},
	} {
		t.Run(name, func(t *testing.T) {
			get := func(url string) int {
				req, err := tc.client.NewRequest(context.Background(), http.MethodGet, url, nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := tc.client.Do(req)
				if err != nil {
					return refused
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				if resp.StatusCode == http.StatusForbidden {
					var p map[string]any
					if err := json.Unmarshal(body, &p); err != nil || p["status"] != 403.0 || p["cause"] != nil ||
						resp.Header.Get("Content-Type") != "application/problem+json" {
						t.Errorf("%s: %s", url, body)
					}
				}
				return resp.StatusCode
			}
			for _, r := range []struct {
				url  string
				want int
			}{
				{off + "/nudm-ueau/v1/x", tc.off}, {on + "/nudm-ueau/v1/x", tc.on}, {two + "/nudm-ueau/v1/x", tc.two},
				{on + "/nudm-ueau/v1/token", tc.token}, {on + "/health", tc.health},
			} {
				if got := get(r.url); got != r.want {
					t.Errorf("%s: %d, want %d", r.url, got, r.want)
				}
			}
		})
	}
	if offLogs.Len() != 0 {
		t.Error("the check ran without the setting")
	}
	found := false
	for _, e := range onLogs.All() {
		m := e.ContextMap()
		types, _ := m["certificate_nf_types"].([]any)
		found = found || m["service"] == "nudm-ueau" && m["certificate"] == "CN=nf" && len(types) == 1 && types[0] == "AMF"
	}
	if !found {
		t.Errorf("no log line for the AMF: %v", onLogs.All())
	}
}

// The example certificate of RFC 9310 Appendix B is not used here: this is the
// DER of its §3 syntax, made by hand.
func TestCertNFTypes(t *testing.T) {
	value, err := hex.DecodeString("300b" + "1603414d46" + "1604" + "50435343")
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{Extensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}}, {Id: idPeNFTypes, Value: value}}}
	if got := certNFTypes(c); !slices.Equal(got, []string{"AMF", "PCSC"}) {
		t.Errorf("types %q", got)
	}
	c.Extensions[1].Value = append(value, 0)
	if got := certNFTypes(c); got != nil {
		t.Errorf("trailing data: %q", got)
	}
}

func TestServerTLSBadFiles(t *testing.T) {
	ca := newTestCA(t, "core")
	dir := t.TempDir()
	c, k := ca.issue(t, x509.ExtKeyUsageServerAuth)
	for name, content := range map[string]string{"c.pem": c, "c.key": k, "empty.pem": "", "text.pem": "no certificate"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := func(name string) string { return filepath.Join(dir, name) }
	for _, tc := range [][3]string{
		{"none.pem", "c.key", ""}, {"c.pem", "none.key", ""},
		{"c.pem", "c.key", "none.pem"}, {"c.pem", "c.key", "empty.pem"}, {"c.pem", "c.key", "text.pem"}, {"c.pem", "c.key", "c.key"},
	} {
		ca := ""
		if tc[2] != "" {
			ca = p(tc[2])
		}
		if _, err := ServerTLS(p(tc[0]), p(tc[1]), ca); err == nil {
			t.Errorf("%v: no error", tc)
		} else if ca != "" && !strings.Contains(err.Error(), "tls_client_ca_file") {
			t.Errorf("%v: %v", tc, err)
		}
	}
}
