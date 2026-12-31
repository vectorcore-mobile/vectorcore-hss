package ausf

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

const (
	testSUPI = "imsi-001010000000001"
	testSUCI = "suci-0-001-01-0000-0-0-0000000001"

	testRAND  = "23553cbe9637a89d218ae64dae47bf35"
	testAUTN  = "55f328b43577b9b94a9ffac354dfafb3"
	testXRES  = "f236a7417272bfb2d66d4d670733b527"
	testKAUSF = "474698caf02cc715db2ec0726510cfee6caa5bb1a649cb01224f2e23af94de1b"

	// Calculated separately from TS 33.501 Annex A.5 and A.6 (see internal/crypto).
	testHXRES = "20a71900b01776bfd773e8c15a825446"
	testKSEAF = "8dff166c02edd5b177950d50cdd3fe93756cc53951856a95cb5ee9aabd35e220"
)

func mustClient(cfg config.SBIClientConfig) *sbi.Client {
	c, err := sbi.NewClient(cfg)
	if err != nil {
		panic(err)
	}
	return c
}

func goodVector(supi string) string {
	return `{"authType":"5G_AKA","supi":"` + supi + `","unknownMember":1,"authenticationVector":{"avType":"5G_HE_AKA","rand":"` +
		testRAND + `","autn":"` + testAUTN + `","xresStar":"` + testXRES + `","kausf":"` + testKAUSF + `"}}`
}

func newH2CServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h2c.NewHandler(h, &http2.Server{}))
	t.Cleanup(srv.Close)
	return srv
}

func newTestClient(apiRoot string) *sbiUDMClient {
	return &sbiUDMClient{client: mustClient(config.SBIClientConfig{}), apiRoot: apiRoot, instanceID: "11111111-1111-4111-8111-111111111111", log: zap.NewNop()}
}

func wantProblem(t *testing.T, err error, status int, cause string) {
	t.Helper()
	var p *problem
	if !errors.As(err, &p) {
		t.Fatalf("error %v (%T), want a problem %d %s", err, err, status, cause)
	}
	if p.Status != status || p.Cause != cause {
		t.Errorf("got %d %s, want %d %s", p.Status, p.Cause, status, cause)
	}
}

func TestGenerateAuthDataRequest(t *testing.T) {
	var path, method string
	var body map[string]any
	srv := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, method = r.URL.Path, r.Method
		if r.ProtoMajor != 2 {
			t.Errorf("HTTP/%d, want HTTP/2", r.ProtoMajor)
		}
		json.NewDecoder(r.Body).Decode(&body)
		io.WriteString(w, goodVector(testSUPI))
	}))
	av, err := newTestClient(srv.URL).generateAuthData(context.Background(), testSUCI, authInfoRequest{
		ServingNetworkName: testSNN, AUSFInstanceID: "id", ResynchronizationInfo: &resyncInfo{Rand: "aa", Auts: "bb"}})
	if err != nil {
		t.Fatal(err)
	}
	if av.supi != testSUPI || len(av.kausf) != 32 {
		t.Errorf("vector %+v", av.supi)
	}
	if method != "POST" || path != "/nudm-ueau/v1/"+testSUCI+"/security-information/generate-auth-data" {
		t.Errorf("%s %s", method, path)
	}
	resync, _ := body["resynchronizationInfo"].(map[string]any)
	if body["servingNetworkName"] != testSNN || body["ausfInstanceId"] != "id" || resync["rand"] != "aa" || resync["auts"] != "bb" {
		t.Errorf("body %v", body)
	}
}

func TestGenerateAuthDataErrors(t *testing.T) {
	for _, c := range []struct {
		name, ue    string
		status      int
		body        string
		wantStatus  int
		wantedCause string
	}{
		{"400 for the SUPI", testSUPI, 400, `{"cause":"MANDATORY_IE_INCORRECT","invalidParams":[{"param":"{supiOrSuci}"}]}`, 400, "MANDATORY_IE_INCORRECT"},
		{"400 for AUTS", testSUPI, 400, `{"cause":"OPTIONAL_IE_INCORRECT","invalidParams":[{"param":"/resynchronizationInfo"}]}`, 400, "OPTIONAL_IE_INCORRECT"},
		{"400 for our own IE", testSUPI, 400, `{"cause":"MANDATORY_IE_MISSING","invalidParams":[{"param":"/ausfInstanceId"}]}`, 500, "UNSPECIFIED_NF_FAILURE"},
		{"SYSTEM_FAILURE", testSUPI, 500, `{"status":500,"cause":"SYSTEM_FAILURE"}`, 500, "AV_GENERATION_PROBLEM"},

		{"USER_NOT_FOUND", testSUPI, 404, `{"status":404,"cause":"USER_NOT_FOUND"}`, 404, "USER_NOT_FOUND"},
		{"404 without cause", testSUPI, 404, `{"status":404}`, 404, "USER_NOT_FOUND"},
		{"404 of another server", testSUPI, 404, "404 page not found", 500, "UNSPECIFIED_NF_FAILURE"},
		{"AUTHENTICATION_REJECTED", testSUPI, 403, `{"cause":"AUTHENTICATION_REJECTED"}`, 403, "AUTHENTICATION_REJECTED"},
		{"403 without cause", testSUPI, 403, ``, 403, "AUTHENTICATION_REJECTED"},
		{"INVALID_HN_PUBLIC_KEY_IDENTIFIER", testSUCI, 403, `{"cause":"INVALID_HN_PUBLIC_KEY_IDENTIFIER"}`, 403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER"},
		{"INVALID_SCHEME_OUTPUT", testSUCI, 403, `{"cause":"INVALID_SCHEME_OUTPUT"}`, 403, "INVALID_SCHEME_OUTPUT"},
		{"UNSUPPORTED_PROTECTION_SCHEME", testSUCI, 501, `{"cause":"UNSUPPORTED_PROTECTION_SCHEME"}`, 501, "UNSUPPORTED_PROTECTION_SCHEME"},
		{"UNSUPPORTED_AUTHENTICATION_METHOD", testSUPI, 501, `{"cause":"UNSUPPORTED_AUTHENTICATION_METHOD"}`, 403, "AUTHENTICATION_REJECTED"},
		{"SCP cannot reach the UDM", testSUPI, 504, `{"cause":"TARGET_NF_NOT_REACHABLE"}`, 504, "UPSTREAM_SERVER_ERROR"},
		{"401", testSUPI, 401, `{"error":"missing_token"}`, 500, "UNSPECIFIED_NF_FAILURE"},

		{"not JSON", testSUPI, 200, `<html>`, 500, "UNSPECIFIED_NF_FAILURE"},
		{"empty object", testSUPI, 200, `{}`, 500, "UNSPECIFIED_NF_FAILURE"},
		{"no vector", testSUPI, 200, `{"authType":"5G_AKA"}`, 500, "UNSPECIFIED_NF_FAILURE"},
		{"short KAUSF", testSUPI, 200, strings.Replace(goodVector(testSUPI), testKAUSF, "4746", 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"no XRES*", testSUPI, 200, strings.Replace(goodVector(testSUPI), "xresStar", "x", 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"SUCI without SUPI", testSUCI, 200, goodVector(""), 500, "UNSPECIFIED_NF_FAILURE"},
		{"another SUPI", testSUPI, 200, goodVector("imsi-001010000000009"), 500, "UNSPECIFIED_NF_FAILURE"},
		{"EAP-TLS", testSUPI, 200, `{"authType":"EAP_TLS"}`, 403, "AUTHENTICATION_REJECTED"},
		{"EAP-AKA' without vector", testSUPI, 200, `{"authType":"EAP_AKA_PRIME"}`, 500, "UNSPECIFIED_NF_FAILURE"},
		{"EAP-AKA' with a 5G HE AV", testSUPI, 200, strings.Replace(goodVector(testSUPI), `"5G_AKA"`, `"EAP_AKA_PRIME"`, 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"short XRES", testSUPI, 200, strings.Replace(goodEAPVector(), testRES, "28d7b0", 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"short CK'", testSUPI, 200, strings.Replace(goodEAPVector(), testCKPrime, "0093", 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"no IK'", testSUPI, 200, strings.Replace(goodEAPVector(), "ikPrime", "x", 1), 500, "UNSPECIFIED_NF_FAILURE"},
		{"too large", testSUPI, 200, strings.Repeat(" ", maxUDMBodySize+1), 500, "UNSPECIFIED_NF_FAILURE"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				io.WriteString(w, c.body)
			}))
			_, err := newTestClient(srv.URL).generateAuthData(context.Background(), c.ue, authInfoRequest{ServingNetworkName: testSNN})
			wantProblem(t, err, c.wantStatus, c.wantedCause)
		})
	}
}

func TestUDMNotReachable(t *testing.T) {
	srv := newH2CServer(t, http.NotFoundHandler())
	srv.Close()
	c := newTestClient(srv.URL)
	_, err := c.generateAuthData(context.Background(), testSUPI, authInfoRequest{})
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
	_, err = c.reportResult(context.Background(), testSUPI, "", authEvent{})
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")

	// A UDM that does not answer in time.
	slow := newH2CServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	ctx, cancel := context.WithTimeout(context.Background(), 50e6)
	defer cancel()
	_, err = newTestClient(slow.URL).generateAuthData(ctx, testSUPI, authInfoRequest{})
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
}

func TestReportAndRemoveResult(t *testing.T) {
	var got []string
	var last map[string]any
	status := http.StatusNoContent
	srv := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		last = nil
		json.NewDecoder(r.Body).Decode(&last)
		if r.Method == http.MethodPost {
			w.Header().Set("Location", "http://scp.example.org:7777/nudm-ueau/v1/"+testSUPI+"/auth-events/42")
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(status)
	}))
	c := newTestClient(srv.URL)
	ev := authEvent{NFInstanceID: "id", Success: true, TimeStamp: "2026-01-01T00:00:00Z", AuthType: "5G_AKA", ServingNetworkName: testSNN}
	id, err := c.reportResult(context.Background(), testSUPI, "", ev)
	if err != nil || id != (storedEvent{"42", srv.URL}) {
		t.Fatalf("%+v err %v", id, err)
	}
	for _, m := range []string{"nfInstanceId", "success", "timeStamp", "authType", "servingNetworkName"} {
		if _, ok := last[m]; !ok {
			t.Errorf("AuthEvent without %s", m)
		}
	}
	if _, ok := last["authRemovalInd"]; ok {
		t.Error("authRemovalInd in a normal report")
	}

	ev.Success, ev.AuthRemovalInd = false, true
	for _, st := range []int{204, 404} {
		status = st
		if err := c.removeResult(context.Background(), testSUPI, id, ev); err != nil {
			t.Errorf("removal answered %d: %v", st, err)
		}
	}
	if last["authRemovalInd"] != true || last["success"] != false {
		t.Errorf("removal body %v", last)
	}
	status = 405
	wantProblem(t, c.removeResult(context.Background(), testSUPI, id, ev), 500, "UNSPECIFIED_NF_FAILURE")
	status = 503
	wantProblem(t, c.removeResult(context.Background(), testSUPI, id, ev), 504, "UPSTREAM_SERVER_ERROR")
	if got[0] != "POST /nudm-ueau/v1/"+testSUPI+"/auth-events" || got[1] != "PUT /nudm-ueau/v1/"+testSUPI+"/auth-events/42" {
		t.Errorf("requests %v", got)
	}
}

func TestValidUEID(t *testing.T) {
	for _, id := range []string{testSUPI, testSUCI, "nai-user@example.org"} {
		if !validUEID(id) {
			t.Errorf("%q refused", id)
		}
	}
	for _, id := range []string{"", ".", "..", "imsi-1/../../nudm-uecm", "a\\b", "a b", "a\n"} {
		if validUEID(id) {
			t.Errorf("%q accepted", id)
		}
	}
}
