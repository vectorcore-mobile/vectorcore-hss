package ausf

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// testNRF signs access tokens as in TS 29.510 table 6.3.5.2.4-1.
type testNRF struct {
	url, keyFile string
	asked        atomic.Int32
	status       int // of the answers
	audience     string
	scope        string
}

func newTestNRF(t *testing.T) *testNRF {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	n := &testNRF{status: 200, audience: "UDM", scope: "nudm-ueau", keyFile: filepath.Join(t.TempDir(), "nrf.pem")}
	if err := os.WriteFile(n.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	n.url = newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/token" || r.FormValue("targetNfType") != "UDM" || r.FormValue("scope") != "nudm-ueau" {
			t.Errorf("%s %v", r.URL, r.Form)
		}
		id := n.asked.Add(1)
		if n.status != 200 {
			w.WriteHeader(n.status)
			io.WriteString(w, `{"error":"unauthorized_client"}`)
			return
		}
		enc := base64.RawURLEncoding.EncodeToString
		in := enc([]byte(`{"alg":"RS256"}`)) + "." + enc(fmt.Appendf(nil, `{"iss":"nrf","sub":"ausf","aud":%q,"scope":%q,"exp":%d,"jti":"%d"}`, n.audience, n.scope, time.Now().Unix()+600, id))
		sum := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Error(err)
		}
		fmt.Fprintf(w, `{"access_token":"%s.%s","token_type":"Bearer","expires_in":600}`, in, enc(sig))
	})).URL
	return n
}

func (n *testNRF) client(apiRoot string) *sbiUDMClient {
	c := newTestClient(apiRoot)
	c.tokens = sbi.NewTokenClient(c.client, n.url, "AUSF", c.instanceID)
	return c
}

// Our UDM checks the tokens the AUSF gets from the NRF.
func TestEndToEndOAuth2(t *testing.T) {
	nrf := newTestNRF(t)
	e := newE2EWith(t, func(u *config.UDMConfig, a *config.AUSFConfig) {
		u.OAuth2Enabled, u.NRFPublicKeyFile = true, nrf.keyFile
		a.OAuth2Enabled, a.NRFAddress = true, nrf.url
	})
	// The AUSF wants a token of the AMF too; that is tested in internal/sbi.
	e.withoutTokenCheck()
	for range 2 {
		ch := e.challenge(testSUCI, nil)
		e.confirmOK(ch, testSUPI)
		if code, _, _ := e.call("DELETE", ch.href, nil); code != http.StatusNoContent {
			t.Errorf("DELETE: %d", code)
		}
	}
	if n := nrf.asked.Load(); n != 1 {
		t.Errorf("%d token requests, want 1", n)
	}

	// Refused by the UDM, with a new token too. The 403 for the scope is not
	// an authentication that is rejected.
	for _, c := range []struct{ audience, scope string }{{"PCF", "nudm-ueau"}, {"UDM", "nudm-sdm"}} {
		nrf.audience, nrf.scope = c.audience, c.scope
		e.ausfServer.udm.(*sbiUDMClient).tokens = nrf.client("").tokens
		nrf.asked.Store(0)
		code, _, res := e.call("POST", e.ausf.URL+"/nausf-auth/v1/ue-authentications", map[string]any{"supiOrSuci": testSUCI, "servingNetworkName": testSNN})
		if code != 500 || res["cause"] != "UNSPECIFIED_NF_FAILURE" || nrf.asked.Load() != 2 {
			t.Errorf("%v: %d %v, %d token requests", c, code, res["cause"], nrf.asked.Load())
		}
	}
}

func TestNoTokenForTheUDM(t *testing.T) {
	udm := newH2CServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("request without a token") }))
	nrf := newTestNRF(t)
	ask := func() error {
		_, err := nrf.client(udm.URL).generateAuthData(context.Background(), testSUPI, authInfoRequest{ServingNetworkName: testSNN})
		return err
	}
	nrf.status = 400
	wantProblem(t, ask(), 500, "UNSPECIFIED_NF_FAILURE")
	nrf.status = 503
	wantProblem(t, ask(), 504, "UPSTREAM_SERVER_ERROR")
	nrf.url = "http://127.0.0.1:1"
	wantProblem(t, ask(), 504, "UPSTREAM_SERVER_ERROR")
}

// Tokens are used if and only if they are checked.
func TestTokensFollowTheSetting(t *testing.T) {
	for _, c := range []struct{ enabled, bypass, want bool }{{true, false, true}, {true, true, false}, {false, false, false}, {false, true, false}} {
		cfg := testConfig()
		cfg.OAuth2Enabled, cfg.OAuth2Bypass, cfg.NRFAddress = c.enabled, c.bypass, "http://192.0.2.9:7777"
		s, err := New(cfg, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		if got := s.udm.(*sbiUDMClient).tokens != nil; got != c.want {
			t.Errorf("%+v: tokens %v", c, got)
		}
	}
}
