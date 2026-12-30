package sbi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// Keys and tokens made with OpenSSL, not with this code. Claims: aud UDM,
// scope "nudm-sdm nudm-ueau", exp 2000000000.
const (
	testRSAPublicKey = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1DMuPnipJv7S247FRNB9
0tOYmHFdoluuBmbU17zRBPXo8ZAALEClU72AEgEDItfnfwCRhA58eUdGZecO0UDF
jEUDatZSY6rihcgMdIP3/KkpQDA8dr9XRE62Fc/9xZqYUN9tJ2t6izA57mkeSevt
dTs6LEwvBzyIADNV8t7DNOcH0xkzwgtz156CWFb8tV5Nl+Iu0gAFRVju/1UFp/10
MXHBkUEQbUD+kVTN9BMtHLfj9DabbxwWCv0+z9XAAsdAB2lgAbArcyftLoU5y5M1
gWQooiZ/t3PxJnk8JkC4FDI5/tL9Njn/8/T2FiJ7p4s+O0JcwYMKnsPbEzkLE44p
jwIDAQAB
-----END PUBLIC KEY-----
`
	testECCertificate = `-----BEGIN CERTIFICATE-----
MIIBizCCATGgAwIBAgIUOvGDVmyw0goZIRmwcnC68KU3+McwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPbnJmLmV4YW1wbGUub3JnMCAXDTI2MTIzMDA5MTczOFoYDzIx
MjYxMjA2MDkxNzM4WjAaMRgwFgYDVQQDDA9ucmYuZXhhbXBsZS5vcmcwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATy/qKc+3TIYyRdEMD/qDQqozWj0lyqhd0gw0HB
6ZEsN/fh/OIrX+cgRZLkYXa99bmtW2AF/6usOMROkTolTp8Uo1MwUTAdBgNVHQ4E
FgQURRZ6bBjv6kO2IzoqnHHpVg5xq6UwHwYDVR0jBBgwFoAURRZ6bBjv6kO2Izoq
nHHpVg5xq6UwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBJdNBQ
O+gjiBsXvrz9X5oU2aSKw3x+yrQzagYW8R8/ZAIhAPEowvRqCO13IhB1AlLhV+sO
XInEdIEQjTN042KI4j4+
-----END CERTIFICATE-----
`
	testRS256Token = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiI0OTQ3YTY5YS1mNjFiLTRiYzEtYjlkYS00N2M5YzVkMTRiNjQiLCJzdWIiOiI0ZTBiMjc2MC0wMzU2LTQyYzQtYjczOS04ZDZhYWE0OTFiNjMiLCJhdWQiOiJVRE0iLCJzY29wZSI6Im51ZG0tc2RtIG51ZG0tdWVhdSIsImV4cCI6MjAwMDAwMDAwMH0.Neb7jydCAQWnzhvQTUhF3L8fxdiINnD3ANrl25OntdLT-zh1BlKqRju0TUGyoNvSD6x05qRv9KHXkZaLxGOnEtafsiu_fnVMiaIJWEMdhlzyVnw5qhIJ9FVCwLayqCK4t0ffPjGkCj71FW1BoEGZU5hj0WfpoZlR3IeBpz9B01gHM1cEirJtT2GJY9YMOv735yiq1KIydVlJbh1vi2xI1P6pF38OPLuBpplUJva2MYL04_o3sw4WDNdRh_bFGXqr-u9mvEDbO-3uLyPSpV6G-3KOPmVxnKnsrkK7Irp7pM6fMBztXoVoicHt9sGOU8BY5RUWNTzYQ3relcOj2viHgg"
	testES256Token = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiI0OTQ3YTY5YS1mNjFiLTRiYzEtYjlkYS00N2M5YzVkMTRiNjQiLCJzdWIiOiI0ZTBiMjc2MC0wMzU2LTQyYzQtYjczOS04ZDZhYWE0OTFiNjMiLCJhdWQiOiJVRE0iLCJzY29wZSI6Im51ZG0tc2RtIG51ZG0tdWVhdSIsImV4cCI6MjAwMDAwMDAwMH0.BBJLQjoi9jCbOB9do3zEYykVImM9aihTkZDmVY2uHK2FIV4D7OZuLtW7zPGlecWjtqaC1Fg8rXZ4ExPydblV5Q"
)

const testInstanceID = "11111111-2222-4333-8444-555555555555"

func newTestCheck(t *testing.T, pemKeys string, nfTypes ...string) *TokenCheck {
	t.Helper()
	file := filepath.Join(t.TempDir(), "nrf.pem")
	if err := os.WriteFile(file, []byte(pemKeys), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := NewTokenCheck(true, false, file, testInstanceID, zap.NewNop(), nfTypes...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTokenFromOpenSSL(t *testing.T) {
	both := newTestCheck(t, testRSAPublicKey+testECCertificate, "UDM", "UDR")
	before := time.Unix(1999999999, 0)
	for name, token := range map[string]string{"RS256": testRS256Token, "ES256": testES256Token} {
		if err := both.validate(token, "nudm-ueau", before); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := both.validate(token, "nudm-ueau", time.Unix(2000000000, 0)); err == nil {
			t.Errorf("%s: accepted when expired", name)
		}
		if err := both.validate(token, "nudm-uecm", before); err != errScope {
			t.Errorf("%s: other scope: %v", name, err)
		}
		if err := newTestCheck(t, testRSAPublicKey+testECCertificate, "PCF").validate(token, "nudm-ueau", before); err == nil {
			t.Errorf("%s: a token for a UDM is accepted by a PCF", name)
		}
		p := strings.Split(token, ".")
		claims, _ := base64.RawURLEncoding.DecodeString(p[1])
		p[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(claims), "nudm-sdm", "nudm-uecm", 1)))
		if err := both.validate(strings.Join(p, "."), "nudm-ueau", before); err == nil {
			t.Errorf("%s: accepted with changed claims", name)
		}
	}
	if err := newTestCheck(t, testECCertificate, "UDM").validate(testRS256Token, "nudm-ueau", before); err == nil {
		t.Error("RS256 token accepted without its key")
	}
}

// signToken signs claims with RS256, or puts alg in the header as given.
func signToken(t *testing.T, key *rsa.PrivateKey, alg string, claims map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	in := enc([]byte(`{"alg":"`+alg+`"}`)) + "." + enc(raw)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + enc(sig)
}

// The answers of TS 29.500 §6.7.3.
func TestTokenCheckAnswers(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	check := newTestCheck(t, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), "UDM", "UDR")
	core, logs := observer.New(zap.DebugLevel)
	h := InboundMetadataMiddleware(nil, "h2c")(check.Require("nudm-ueau", zap.New(core), http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))

	exp := time.Now().Add(time.Hour).Unix()
	good := func(change func(map[string]any)) map[string]any {
		c := map[string]any{"iss": "nrf", "sub": "ausf", "aud": "UDM", "scope": "nudm-ueau", "exp": exp}
		if change != nil {
			change(c)
		}
		return c
	}
	bearer := func(alg string, c map[string]any) string { return "Bearer " + signToken(t, key, alg, c) }
	const realm = `Bearer realm="http://udm.example.org/nudm-ueau/v1"`
	const invalid = realm + `, error="invalid_token"`
	for _, c := range []struct {
		name, auth, want string
		code             int
	}{
		{"no token", "", realm, 401},
		{"other scheme", "Basic abc", realm, 401},
		{"empty token", "Bearer ", realm, 401},
		{"not a token", "Bearer abc", invalid, 401},
		{"NF type", bearer("RS256", good(nil)), "", 204},
		{"scheme in lower case", strings.Replace(bearer("RS256", good(nil)), "Bearer", "bearer", 1), "", 204},
		{"own instance", bearer("RS256", good(func(c map[string]any) { c["aud"] = []string{"x", testInstanceID} })), "", 204},
		{"other instance", bearer("RS256", good(func(c map[string]any) { c["aud"] = []string{"x"} })), invalid, 401},
		{"other NF type", bearer("RS256", good(func(c map[string]any) { c["aud"] = "PCF" })), invalid, 401},
		{"no audience", bearer("RS256", good(func(c map[string]any) { delete(c, "aud") })), invalid, 401},
		{"no expiry", bearer("RS256", good(func(c map[string]any) { delete(c, "exp") })), invalid, 401},
		{"expired", bearer("RS256", good(func(c map[string]any) { c["exp"] = 1 })), invalid, 401},
		{"alg none", bearer("none", good(nil)), invalid, 401},
		{"alg HS256", bearer("HS256", good(nil)), invalid, 401},
		{"unknown claim", bearer("RS256", good(func(c map[string]any) { c["producerNfSetId"] = "s" })), "", 204},
		{"other scope", bearer("RS256", good(func(c map[string]any) { c["scope"] = "nudm-sdm" })),
			realm + `, error="insufficient_scope", scope="nudm-ueau"`, 403},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://udm.example.org/nudm-ueau/v1/imsi-001010000000001/security-information/generate-auth-data", nil)
		req.Header.Set("User-Agent", "AUSF-ausf-1")
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("WWW-Authenticate"); rec.Code != c.code || got != c.want {
			t.Errorf("%s: %d %q, want %d %q", c.name, rec.Code, got, c.code, c.want)
		}
	}
	for _, e := range logs.All() {
		m := e.ContextMap()
		if m["requester_nf_type"] != "AUSF" || m["required_scope"] != "nudm-ueau" {
			t.Fatalf("log entry without the requester or scope: %v", m)
		}
		for k, v := range m {
			if s, ok := v.(string); ok && strings.Contains(s, "eyJ") {
				t.Fatalf("a token is in the log field %s", k)
			}
		}
	}
}

func TestTokenCheckSetup(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	keyFile := filepath.Join(t.TempDir(), "nrf.pem")
	if err := os.WriteFile(keyFile, []byte(testRSAPublicKey), 0o600); err != nil {
		t.Fatal(err)
	}
	// TS 29.500 §6.7.3: no token may be fine, a token is always checked.
	for _, c := range []struct {
		enabled, bypass           bool
		file                      string
		noToken, badToken, goodTk int
	}{
		{false, false, "", 204, 503, 503},
		{false, true, "", 204, 503, 503},
		{false, false, keyFile, 204, 401, 204},
		{true, true, keyFile, 204, 401, 204},
		{true, false, keyFile, 401, 401, 204},
		{true, false, "", 401, 503, 503},
	} {
		check, err := NewTokenCheck(c.enabled, c.bypass, c.file, "id", zap.NewNop(), "UDM")
		if err != nil {
			t.Fatal(err)
		}
		for auth, want := range map[string]int{"": c.noToken, "Bearer abc": c.badToken, "Bearer " + testRS256Token: c.goodTk} {
			req := httptest.NewRequest(http.MethodGet, "http://udm.example.org/nudm-sdm/v2/x", nil)
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			rec := httptest.NewRecorder()
			check.Require("nudm-sdm", zap.NewNop(), ok).ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("enabled %v, bypass %v, key %v, %.10q: %d, want %d", c.enabled, c.bypass, c.file != "", auth, rec.Code, want)
			}
		}
	}
	for _, enabled := range []bool{true, false} {
		if _, err := NewTokenCheck(enabled, false, "/does/not/exist", "id", zap.NewNop(), "UDM"); err == nil {
			t.Error("a missing key file is accepted")
		}
	}
	for name, raw := range map[string]string{
		"empty": "", "no PEM": "abc",
		"private key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})),
		"broken key":  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}})),
	} {
		if _, err := parsePublicKeys([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
