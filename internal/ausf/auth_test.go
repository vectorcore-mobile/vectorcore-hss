package ausf

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

type fakeUDM struct {
	mu        sync.Mutex
	eap       bool // gives vectors for EAP-AKA'
	authErr   error
	reportErr error
	removeErr error
	requests  []authInfoRequest
	reports   []authEvent
	removals  []string
}

func (f *fakeUDM) generateAuthData(_ context.Context, id string, req authInfoRequest) (*authVector, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authErr != nil {
		return nil, f.authErr
	}
	f.requests = append(f.requests, req)
	supi := id
	if isSUCI(id) {
		supi = testSUPI
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	if f.eap {
		return &authVector{authType: authTypeEAPAKAPrime, supi: supi, rand: h(testRAND), autn: h(testAUTN), xres: h(testRES), ckPrime: h(testCKPrime), ikPrime: h(testIKPrime)}, nil
	}
	return &authVector{authType: authType5GAKA, supi: supi, rand: h(testRAND), autn: h(testAUTN), xresStar: h(testXRES), kausf: h(testKAUSF)}, nil
}

func (f *fakeUDM) reportResult(_ context.Context, _, _ string, ev authEvent) (storedEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reportErr != nil {
		return storedEvent{}, f.reportErr
	}
	f.reports = append(f.reports, ev)
	return storedEvent{id: fmt.Sprint(len(f.reports))}, nil
}

func (f *fakeUDM) removeResult(_ context.Context, supi string, stored storedEvent, ev authEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	f.removals = append(f.removals, fmt.Sprintf("%s %s %v %v", supi, stored.id, ev.Success, ev.AuthRemovalInd))
	return nil
}

func testConfig() config.AUSFConfig {
	cfg := config.AUSFConfig{BindAddress: "::", BindPort: 7777, AdvertiseAddress: "192.0.2.10"}
	cfg.MCC, cfg.MNC = "001", "01"
	cfg.NFInstanceID = "11111111-1111-4111-8111-111111111111"
	cfg.AuthContextTTL, cfg.MaxAuthContexts = time.Minute, 100
	return cfg
}

func newTestServer(t *testing.T, cfg config.AUSFConfig) (*Server, *fakeUDM, http.Handler, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	s, err := New(cfg, zap.New(core))
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeUDM{}
	s.udm = f
	r := chi.NewRouter()
	s.MountRoutes(r)
	return s, f, r, logs
}

func do(h http.Handler, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = "scp.example.org"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func infoBody(ue, snn string) string {
	return `{"supiOrSuci":"` + ue + `","servingNetworkName":"` + snn + `"}`
}

// start does the POST and returns the path of the confirmation.
func start(t *testing.T, h http.Handler, ue string) string {
	t.Helper()
	rec := do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(ue, testSNN))
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST: %d %s", rec.Code, rec.Body)
	}
	return strings.TrimPrefix(rec.Header().Get("Location"), "http://192.0.2.10:7777") + "/5g-aka-confirmation"
}

func confirm(h http.Handler, path, resStar string) (int, string) {
	rec := do(h, "PUT", path, `{"resStar":"`+resStar+`"}`)
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func wantHTTPProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, cause string) {
	t.Helper()
	var p problem
	json.Unmarshal(rec.Body.Bytes(), &p)
	if rec.Code != status || p.Status != status || p.Cause != cause || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("got %d %s %s, want %d %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body, status, cause)
	}
}

const (
	success = `{"authResult":"AUTHENTICATION_SUCCESS","supi":"` + testSUPI + `","kseaf":"` + testKSEAF + `"}`
	failure = `{"authResult":"AUTHENTICATION_FAILURE"}`
	wrong   = "00000000000000000000000000000000"
)

func TestAuthenticateAnswer(t *testing.T) {
	_, f, h, _ := newTestServer(t, testConfig())
	rec := do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUCI, testSNN))
	if rec.Code != http.StatusCreated || rec.Header().Get("Content-Type") != "application/3gppHal+json" {
		t.Fatalf("%d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "http://192.0.2.10:7777/nausf-auth/v1/ue-authentications/") {
		t.Errorf("Location %q must have this node's address, not the Host of the request", loc)
	}
	want := `{"authType":"5G_AKA","5gAuthData":{"rand":"` + testRAND + `","autn":"` + testAUTN + `","hxresStar":"` + testHXRES +
		`"},"_links":{"5g-aka":{"href":"` + loc + `/5g-aka-confirmation"}},"servingNetworkName":"` + testSNN + `"}`
	if got := strings.TrimSpace(rec.Body.String()); got != want {
		t.Errorf("body\n got %s\nwant %s", got, want)
	}
	if f.requests[0].AUSFInstanceID != "11111111-1111-4111-8111-111111111111" || f.requests[0].ServingNetworkName != testSNN {
		t.Errorf("request to the UDM: %+v", f.requests[0])
	}
}

func TestAuthenticateRefusals(t *testing.T) {
	for _, c := range []struct {
		name, body, origNet string
		status              int
		cause               string
	}{
		{"not JSON", `{`, "", 400, "INVALID_MSG_FORMAT"},
		{"wrong type", `{"supiOrSuci":1}`, "", 400, "INVALID_MSG_FORMAT"},
		{"no UE id", `{"servingNetworkName":"` + testSNN + `"}`, "", 400, "MANDATORY_IE_MISSING"},
		{"UE id with a path", infoBody("imsi-1/../x", testSNN), "", 400, "MANDATORY_IE_INCORRECT"},
		{"no serving network", `{"supiOrSuci":"` + testSUPI + `"}`, "", 400, "MANDATORY_IE_MISSING"},
		{"2-digit MNC", infoBody(testSUPI, "5G:mnc01.mcc001.3gppnetwork.org"), "", 400, "MANDATORY_IE_INCORRECT"},
		{"bad RAND", `{"supiOrSuci":"` + testSUPI + `","servingNetworkName":"` + testSNN + `","resynchronizationInfo":{"rand":"00","auts":"` + wrong[:28] + `"}}`, "", 400, "OPTIONAL_IE_INCORRECT"},
		{"no AUTS", `{"supiOrSuci":"` + testSUPI + `","servingNetworkName":"` + testSNN + `","resynchronizationInfo":{"rand":"` + wrong + `"}}`, "", 400, "OPTIONAL_IE_INCORRECT"},
		{"other PLMN", infoBody(testSUPI, "5G:mnc002.mcc001.3gppnetwork.org"), "", 403, "SERVING_NETWORK_NOT_AUTHORIZED"},
		{"NSWO", infoBody(testSUPI, "5G:NSWO"), "", 403, "SERVING_NETWORK_NOT_AUTHORIZED"},
		{"header of another PLMN", infoBody(testSUPI, testSNN), "001-02", 403, "SERVING_NETWORK_NOT_AUTHORIZED"},
		{"header with another NID", infoBody(testSUPI, testSNN), "001-01-000007ed9d5", 403, "SERVING_NETWORK_NOT_AUTHORIZED"},
		{"malformed header", infoBody(testSUPI, testSNN), "xyz", 400, "OPTIONAL_IE_INCORRECT"},
		{"too large", `{"supiOrSuci":"` + strings.Repeat("a", maxBodySize) + `"}`, "", 413, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, f, h, _ := newTestServer(t, testConfig())
			var hdr []string
			if c.origNet != "" {
				hdr = []string{origNetHeader, c.origNet}
			}
			wantHTTPProblem(t, do(h, "POST", "/nausf-auth/v1/ue-authentications", c.body, hdr...), c.status, c.cause)
			if len(f.requests) != 0 {
				t.Error("the UDM was asked for a vector")
			}
		})
	}
}

func TestServingNetworkAllowed(t *testing.T) {
	cfg := testConfig()
	cfg.AllowedServingPLMNs = []string{"00101", "999123"}
	_, _, h, _ := newTestServer(t, cfg)
	for _, c := range []struct{ snn, origNet string }{
		{testSNN, ""},
		{testSNN, "001-01"},
		{testSNN, "001-001; src: SEPP-sepp001.sepp.example.org"},
		{"5G:mnc123.mcc999.3gppnetwork.org", "999-123"},
		{"5G:mnc123.mcc999.3gppnetwork.org:000007ED9D5", "999-123-000007ed9d5"},
	} {
		var hdr []string
		if c.origNet != "" {
			hdr = []string{origNetHeader, c.origNet}
		}
		if rec := do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUPI, c.snn), hdr...); rec.Code != http.StatusCreated {
			t.Errorf("%s from %q: %d %s", c.snn, c.origNet, rec.Code, rec.Body)
		}
	}
}

func TestConfirmSuccess(t *testing.T) {
	for _, ue := range []string{testSUPI, testSUCI} {
		_, f, h, _ := newTestServer(t, testConfig())
		path := start(t, h, ue)
		if code, body := confirm(h, path, strings.ToUpper(testXRES)); code != 200 || body != success {
			t.Fatalf("%d %s", code, body)
		}
		if len(f.reports) != 1 || !f.reports[0].Success || f.reports[0].AuthType != "5G_AKA" || f.reports[0].ServingNetworkName != testSNN || f.reports[0].NFInstanceID == "" {
			t.Fatalf("reports %+v", f.reports)
		}
		if _, err := time.Parse(time.RFC3339, f.reports[0].TimeStamp); err != nil {
			t.Error(err)
		}
		// Repeated: the same answer, no second report.
		if code, body := confirm(h, path, testXRES); code != 200 || body != success || len(f.reports) != 1 {
			t.Errorf("repeated PUT: %d %s, %d reports", code, body, len(f.reports))
		}
		// Another RES* gets no key and does not change the result.
		if _, body := confirm(h, path, wrong); body != failure || len(f.reports) != 1 {
			t.Errorf("another RES*: %s, %d reports", body, len(f.reports))
		}
		if _, body := confirm(h, path, testXRES); body != success {
			t.Errorf("result changed: %s", body)
		}
	}
}

func TestConfirmFailure(t *testing.T) {
	for name, body := range map[string]string{"wrong": `{"resStar":"` + wrong + `"}`, "null": `{"resStar":null}`} {
		t.Run(name, func(t *testing.T) {
			_, f, h, _ := newTestServer(t, testConfig())
			path := start(t, h, testSUCI)
			rec := do(h, "PUT", path, body)
			if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != failure {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if len(f.reports) != 1 || f.reports[0].Success {
				t.Errorf("reports %+v", f.reports)
			}
			// One vector gets one attempt.
			if _, body := confirm(h, path, testXRES); body != failure || len(f.reports) != 1 {
				t.Errorf("right RES* after a failure: %s, %d reports", body, len(f.reports))
			}
			wantHTTPProblem(t, do(h, "PUT", strings.Replace(path, "/5g-aka", "x/5g-aka", 1), body), 404, "CONTEXT_NOT_FOUND")
		})
	}
	// A failure stays a failure when the UDM cannot be told.
	_, f, h, _ := newTestServer(t, testConfig())
	path := start(t, h, testSUCI)
	f.reportErr = noAnswer()
	if code, body := confirm(h, path, wrong); code != 200 || body != failure {
		t.Errorf("%d %s", code, body)
	}
}

func TestConfirmBadRequests(t *testing.T) {
	_, f, h, _ := newTestServer(t, testConfig())
	path := start(t, h, testSUCI)
	for body, cause := range map[string]string{
		`{}`:                                     "MANDATORY_IE_MISSING",
		`{"resStar":1}`:                          "MANDATORY_IE_INCORRECT",
		`{"resStar":""}`:                         "MANDATORY_IE_INCORRECT",
		`{"resStar":"f2"}`:                       "MANDATORY_IE_INCORRECT",
		`{"resStar":"` + "zz" + wrong[2:] + `"}`: "MANDATORY_IE_INCORRECT",
		`[]`:                                     "INVALID_MSG_FORMAT",
	} {
		wantHTTPProblem(t, do(h, "PUT", path, body), 400, cause)
	}
	// None of them used up the attempt.
	if _, body := confirm(h, path, testXRES); body != success || len(f.reports) != 1 {
		t.Errorf("%s, %d reports", body, len(f.reports))
	}
}

// TS 33.501 §6.1.3.2.0 steps 11 and 12: the RES* alone decides, and a success
// has the key, also when the result cannot be reported to the UDM.
func TestConfirmReportFails(t *testing.T) {
	_, f, h, logs := newTestServer(t, testConfig())
	path := start(t, h, testSUCI)
	f.reportErr = noAnswer()
	if code, body := confirm(h, path, testXRES); code != 200 || body != success {
		t.Fatalf("%d %s", code, body)
	}
	if n := logs.FilterMessage("ausf: successful authentication not reported to the UDM").Len(); n != 1 {
		t.Errorf("%d log lines about the report", n)
	}
	if _, body := confirm(h, path, wrong); body != failure {
		t.Errorf("another RES*: %s", body)
	}
	// A repeated PUT gets the same answer and tries the report again, once.
	f.reportErr = nil
	for i := 0; i < 2; i++ {
		if _, body := confirm(h, path, testXRES); body != success || len(f.reports) != 1 {
			t.Errorf("repeated PUT: %s, %d reports", body, len(f.reports))
		}
	}
	if rec := do(h, "DELETE", path, ""); rec.Code != 204 || len(f.removals) != 1 {
		t.Errorf("DELETE after a late report: %d, removals %q", rec.Code, f.removals)
	}

	// Never reported: nothing to remove in the UDM.
	path = start(t, h, testSUCI)
	f.reportErr = noAnswer()
	confirm(h, path, testXRES)
	if rec := do(h, "DELETE", path, ""); rec.Code != 204 || len(f.removals) != 1 {
		t.Errorf("DELETE without a report: %d, removals %q", rec.Code, f.removals)
	}
}

func TestExpiredAndReplacedContext(t *testing.T) {
	cfg := testConfig()
	cfg.AuthContextTTL = 20 * time.Millisecond
	s, _, h, _ := newTestServer(t, cfg)
	path := start(t, h, testSUCI)
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		s.store.mu.Lock()
		n := len(s.store.pending)
		s.store.mu.Unlock()
		if n == 0 {
			break
		}
	}
	wantHTTPProblem(t, do(h, "PUT", path, `{"resStar":"`+testXRES+`"}`), 404, "CONTEXT_NOT_FOUND")

	// A new authentication of the same UE replaces the old one, whether it
	// used its SUPI or a SUCI.
	_, _, h, _ = newTestServer(t, testConfig())
	first, second := start(t, h, testSUCI), start(t, h, testSUPI)
	wantHTTPProblem(t, do(h, "PUT", first, `{"resStar":"`+testXRES+`"}`), 404, "CONTEXT_NOT_FOUND")
	if _, body := confirm(h, second, testXRES); body != success {
		t.Error(body)
	}
}

func TestContextLimit(t *testing.T) {
	cfg := testConfig()
	cfg.MaxAuthContexts = 20
	s, f, h, _ := newTestServer(t, cfg)
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(fmt.Sprintf("imsi-0010100000%05d", i), testSNN))
		}()
	}
	wg.Wait()
	if n := len(s.store.pending); n != 20 {
		t.Errorf("%d contexts, want 20", n)
	}
	asked := len(f.requests)
	wantHTTPProblem(t, do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUPI, testSNN)), 500, "INSUFFICIENT_RESOURCES")
	if len(f.requests) != asked {
		t.Error("a vector was used up for a refused authentication")
	}
}

func TestRemove(t *testing.T) {
	_, f, h, _ := newTestServer(t, testConfig())
	path := start(t, h, testSUCI)
	confirm(h, path, testXRES)

	f.removeErr = noAnswer()
	wantHTTPProblem(t, do(h, "DELETE", path, ""), 504, "UPSTREAM_SERVER_ERROR")
	f.removeErr = nil
	if rec := do(h, "DELETE", path, ""); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
	if len(f.removals) != 1 || f.removals[0] != testSUPI+" 1 false true" {
		t.Errorf("removals %q", f.removals)
	}
	wantHTTPProblem(t, do(h, "DELETE", path, ""), 404, "CONTEXT_NOT_FOUND")
	wantHTTPProblem(t, do(h, "PUT", path, `{"resStar":"`+testXRES+`"}`), 404, "CONTEXT_NOT_FOUND")

	// Before a result there is nothing to remove in the UDM.
	path = start(t, h, testSUCI)
	if rec := do(h, "DELETE", path, ""); rec.Code != 204 || len(f.removals) != 1 {
		t.Errorf("%d, removals %q", rec.Code, f.removals)
	}
}

func TestUDMErrorReachesAMF(t *testing.T) {
	_, f, h, _ := newTestServer(t, testConfig())
	f.authErr = newProblem(404, causeUserNotFound, "")
	wantHTTPProblem(t, do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUPI, testSNN)), 404, "USER_NOT_FOUND")
}

// No vector or key may be in the log at any level.
func TestNoSecretsInLog(t *testing.T) {
	_, f, h, logs := newTestServer(t, testConfig())
	path := start(t, h, testSUCI)
	f.reportErr = noAnswer()
	confirm(h, path, testXRES)
	f.reportErr = nil
	confirm(h, path, testXRES)
	do(h, "DELETE", path, "")
	path = start(t, h, testSUPI)
	confirm(h, path, wrong)
	do(h, "PUT", path, `{"resStar":"`+testXRES+`00"}`)
	if logs.Len() < 5 {
		t.Fatalf("only %d log lines", logs.Len())
	}
	for _, e := range logs.All() {
		b, _ := json.Marshal(e.ContextMap())
		line := strings.ToLower(e.Message + string(b))
		for name, secret := range map[string]string{"XRES*": testXRES, "KAUSF": testKAUSF, "KSEAF": testKSEAF, "RES*": wrong} {
			if strings.Contains(line, secret) {
				t.Errorf("%s in the log: %s", name, line)
			}
		}
	}
}

func TestAddresses(t *testing.T) {
	for _, c := range []struct {
		name             string
		edit             func(*config.AUSFConfig)
		wantUDM, wantURI string
	}{
		{"wildcard", func(c *config.AUSFConfig) { c.AdvertiseAddress = "" }, "http://127.0.0.1:7777", ""},
		{"concrete", func(c *config.AUSFConfig) { c.BindAddress, c.AdvertiseAddress = "192.0.2.7", "" }, "http://192.0.2.7:7777", "http://192.0.2.7:7777"},
		{"loopback lab", func(c *config.AUSFConfig) { c.BindAddress, c.AdvertiseAddress = "127.0.0.11", "" }, "http://127.0.0.11:7777", "http://127.0.0.11:7777"},
		{"scp", func(c *config.AUSFConfig) {
			c.SBIClient = config.SBIClientConfig{Mode: "scp", SCPAddress: "http://192.0.2.200:7777"}
		}, "http://192.0.2.10:7777", "http://192.0.2.10:7777"},
		{"scp to loopback", func(c *config.AUSFConfig) {
			c.AdvertiseAddress, c.BindAddress = "", "127.0.0.11"
			c.SBIClient = config.SBIClientConfig{Mode: "scp", SCPAddress: "http://192.0.2.200:7777"}
		}, "error", ""},
		{"tls", func(c *config.AUSFConfig) { c.TLSCertFile, c.UDMAddress = "c", "https://udm.example.org" }, "https://udm.example.org", "https://192.0.2.10:7777"},
		{"tls with a name", func(c *config.AUSFConfig) {
			c.TLSCertFile, c.FQDN, c.UDMAddress = "c", "hss.example.org", "https://udm.example.org"
		}, "https://udm.example.org", "https://hss.example.org:7777"},
		{"name without tls", func(c *config.AUSFConfig) { c.FQDN, c.UDMAddress = "hss.example.org", "http://udm.example.org" }, "http://udm.example.org", "http://192.0.2.10:7777"},
		{"no PLMN", func(c *config.AUSFConfig) { c.MCC = "" }, "error", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := testConfig()
			c.edit(&cfg)
			s, err := New(cfg, zap.NewNop())
			if c.wantUDM == "error" {
				if err == nil {
					t.Error("no error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.udm.(*sbiUDMClient).apiRoot; got != c.wantUDM || s.advertised != c.wantURI {
				t.Errorf("UDM %q URI %q, want %q %q", got, s.advertised, c.wantUDM, c.wantURI)
			}
		})
	}

	// Without a known address: the one the request came in on.
	cfg := testConfig()
	cfg.AdvertiseAddress = ""
	_, _, h, _ := newTestServer(t, cfg)
	srv := newH2CServer(t, h)
	req, _ := http.NewRequest("POST", srv.URL+"/nausf-auth/v1/ue-authentications", strings.NewReader(infoBody(testSUPI, testSNN)))
	req.Host = "scp.example.org"
	resp, err := newTestClient("").client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, srv.URL+"/") {
		t.Errorf("Location %q, want the address %s", loc, srv.URL)
	}
}

// TS 29.509 §5.2.2.3.
func TestDeregister(t *testing.T) {
	s, udm, h, _ := newTestServer(t, testConfig())
	const url = "/nausf-auth/v1/ue-authentications/deregister"
	body := `{"supi":"` + testSUPI + `"}`

	wantHTTPProblem(t, do(h, "POST", url, body), 404, "CONTEXT_NOT_FOUND")
	path := start(t, h, testSUPI)
	// The challenge is not answered yet: nothing is stale, and it goes on.
	wantHTTPProblem(t, do(h, "POST", url, body), 404, "CONTEXT_NOT_FOUND")
	if code, b := confirm(h, path, testXRES); code != 200 || !strings.Contains(b, "AUTHENTICATION_SUCCESS") {
		t.Fatalf("confirmation: %d %s", code, b)
	}

	wantHTTPProblem(t, do(h, "POST", url, `{"supi":"imsi-001010000000002"}`), 404, "CONTEXT_NOT_FOUND")
	wantHTTPProblem(t, do(h, "POST", url, `{}`), 400, "MANDATORY_IE_MISSING")
	wantHTTPProblem(t, do(h, "POST", url, `{"supi":"`+testSUCI+`"}`), 400, "MANDATORY_IE_INCORRECT")
	wantHTTPProblem(t, do(h, "POST", url, `[`), 400, "INVALID_MSG_FORMAT")
	if len(s.store.pending) != 1 {
		t.Fatal("cleared by a refused request")
	}

	if rec := do(h, "POST", url, body); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Errorf("deregistration: %d %s", rec.Code, rec.Body)
	}
	if len(s.store.pending) != 0 {
		t.Error("the keys are still there")
	}
	if code, b := confirm(h, path, testXRES); code != 404 {
		t.Errorf("KSEAF after the deregistration: %d %s", code, b)
	}
	// The AMF can still have the result removed in the UDM.
	if rec := do(h, "DELETE", path, ""); rec.Code != 204 || len(udm.removals) != 1 {
		t.Errorf("removal: %d, %d at the UDM", rec.Code, len(udm.removals))
	}
	wantHTTPProblem(t, do(h, "POST", url, body), 404, "CONTEXT_NOT_FOUND")
}

// TS 29.500 §5.2.7.2 and §6.9.2.1.
func TestHTTPErrors(t *testing.T) {
	_, _, h, _ := newTestServer(t, testConfig())
	const url = "/nausf-auth/v1/ue-authentications"
	good := infoBody(testSUPI, testSNN)

	wantHTTPProblem(t, do(h, "POST", url, good, "Content-Type", "text/plain"), 415, "")
	rec := do(h, "POST", url, good, "Content-Encoding", "gzip")
	wantHTTPProblem(t, rec, 415, "")
	if got := rec.Header().Get("Accept-Encoding"); got != "identity" {
		t.Errorf("Accept-Encoding %q", got)
	}
	if rec := do(h, "POST", url, good, "Content-Type", "application/json; charset=utf-8", "Content-Encoding", "identity"); rec.Code != 201 {
		t.Errorf("with a charset: %d %s", rec.Code, rec.Body)
	}

	for _, m := range []string{"GET", "PATCH", "HEAD", "OPTIONS"} {
		wantHTTPProblem(t, do(h, m, url, ""), 501, "")
	}
	wantHTTPProblem(t, do(h, "POST", url+"/x/prose-auth", good), 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")
	wantHTTPProblem(t, do(h, "DELETE", "/nausf-auth/v1/rg-authentications", ""), 404, "")
	for path, allow := range map[string]string{url: "POST", url + "/x/5g-aka-confirmation": "PUT DELETE"} {
		m := "PUT"
		if allow != "POST" {
			m = "POST"
		}
		rec := do(h, m, path, good)
		got := strings.Join(rec.Header().Values("Allow"), " ")
		if rec.Code != 405 || got != allow && got != "DELETE PUT" {
			t.Errorf("%s %s: %d, Allow %q", m, path, rec.Code, got)
		}
	}
}

// TS 33.501 §6.1.2 (Disaster Roaming), TS 29.509 table 6.1.6.2.2-1 (CAG).
func TestDisasterRoamingAndCAG(t *testing.T) {
	_, udm, h, _ := newTestServer(t, testConfig())
	with := func(member string) string {
		return strings.Replace(infoBody(testSUPI, testSNN), "{", "{"+member+",", 1)
	}
	post := func(member string) *httptest.ResponseRecorder {
		return do(h, "POST", "/nausf-auth/v1/ue-authentications", with(member))
	}
	wantHTTPProblem(t, post(`"disasterRoamingInd":true`), 403, "SERVING_NETWORK_NOT_AUTHORIZED")
	wantHTTPProblem(t, post(`"cellCagInfo":["0000000a","x"]`), 400, "OPTIONAL_IE_INCORRECT")
	if len(udm.requests) != 0 {
		t.Fatal("the UDM was asked")
	}
	if rec := post(`"disasterRoamingInd":false`); rec.Code != 201 || udm.requests[0].CellCagInfo != nil {
		t.Errorf("without Disaster Roaming: %d %+v", rec.Code, udm.requests)
	}
	if rec := post(`"cellCagInfo":["0000000a"]`); rec.Code != 201 || len(udm.requests[1].CellCagInfo) != 1 || udm.requests[1].CellCagInfo[0] != "0000000a" {
		t.Errorf("CAG cell: %d %+v", rec.Code, udm.requests)
	}
}
