package udm

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// The error answers of the UDM and UDR: ProblemDetails with the causes of
// TS 29.500 table 5.2.7.2-1, TS 29.503 §6.1.7.3, §6.2.7.3 and §6.3.7.3 and
// TS 29.504 table 6.1.6-2.
func TestErrorAnswers(t *testing.T) {
	s, db := newTestUDMServer(t)
	imsi := "001010000000001"
	if err := db.Create(&models.AUC{Ki: strings.Repeat("0", 32), OPc: strings.Repeat("0", 32), AMF: "8000", IMSI: &imsi}).Error; err != nil {
		t.Fatal(err)
	}
	s.hnet = annexC4Keys(t)
	r := chi.NewRouter()
	s.mountRoutes(r)

	const (
		ueau = "/nudm-ueau/v1/"
		gen  = "/security-information/generate-auth-data"
		good = `{"servingNetworkName":"5G:mnc001.mcc001.3gppnetwork.org","ausfInstanceId":"11111111-1111-4111-8111-111111111111"}`
		suci = "suci-0-274-012-0-"
	)
	resync := strings.Replace(good, "{", `{"resynchronizationInfo":{"rand":"00","auts":"zz"},`, 1)
	for name, c := range map[string]struct {
		method, path, body string
		status             int
		cause, param       string
	}{
		"scheme 3":           {"POST", ueau + suci + "3-1-" + c43Output + gen, good, 501, "UNSUPPORTED_PROTECTION_SCHEME", ""},
		"scheme f":           {"POST", ueau + suci + "f-1-" + c43Output + gen, good, 501, "UNSUPPORTED_PROTECTION_SCHEME", ""},
		"unknown key":        {"POST", ueau + suci + "1-9-" + c43Output + gen, good, 403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER", ""},
		"key of profile B":   {"POST", ueau + suci + "1-2-" + c43Output + gen, good, 403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER", ""},
		"wrong MAC":          {"POST", ueau + suci + "1-1-" + c43Output[:len(c43Output)-1] + "0" + gen, good, 403, "INVALID_SCHEME_OUTPUT", ""},
		"output too short":   {"POST", ueau + suci + "1-1-00" + gen, good, 403, "INVALID_SCHEME_OUTPUT", ""},
		"output not hex":     {"POST", ueau + suci + "1-1-xyz" + gen, good, 403, "INVALID_SCHEME_OUTPUT", ""},
		"null scheme, MSIN":  {"POST", ueau + suci + "0-0-12a" + gen, good, 403, "INVALID_SCHEME_OUTPUT", ""},
		"SUCI of an unknown": {"POST", ueau + suci + "1-1-" + c43Output + gen, good, 404, "USER_NOT_FOUND", ""},
		"SUCI of a NAI":      {"POST", ueau + "suci-1-my-realm.org-0-0-0-user" + gen, good, 404, "USER_NOT_FOUND", ""},
		"NAI":                {"POST", ueau + "nai-user@example.org" + gen, good, 404, "USER_NOT_FOUND", ""},
		"malformed SUCI":     {"POST", ueau + "suci-0-274" + gen, good, 400, "MANDATORY_IE_INCORRECT", "{supiOrSuci}"},
		"malformed SUPI":     {"POST", ueau + "imsi-12x" + gen, good, 400, "MANDATORY_IE_INCORRECT", "{supiOrSuci}"},
		"unknown SUPI":       {"POST", ueau + "imsi-001010000000099" + gen, good, 404, "USER_NOT_FOUND", ""},
		"body":               {"POST", ueau + "imsi-001010000000001" + gen, "<", 400, "INVALID_MSG_FORMAT", ""},
		"no SNN":             {"POST", ueau + "imsi-001010000000001" + gen, "{}", 400, "MANDATORY_IE_MISSING", "/servingNetworkName"},
		"no ausfInstanceId":  {"POST", ueau + "imsi-001010000000001" + gen, strings.Replace(good, "ausfInstanceId", "x", 1), 400, "MANDATORY_IE_MISSING", "/ausfInstanceId"},
		"CAG cell":           {"POST", ueau + "imsi-001010000000001" + gen, strings.Replace(good, "{", `{"cellCagInfo":["0000000a"],`, 1), 403, "AUTHENTICATION_REJECTED", ""},
		"Disaster Roaming":   {"POST", ueau + "imsi-001010000000001" + gen, strings.Replace(good, "{", `{"disasterRoamingInd":true,`, 1), 403, "AUTHENTICATION_REJECTED", ""},
		"wrong SNN":          {"POST", ueau + "imsi-001010000000001" + gen, strings.Replace(good, "5G:mnc001", "5G:mnc1", 1), 400, "MANDATORY_IE_INCORRECT", "/servingNetworkName"},

		"AUTS": {"POST", ueau + "imsi-001010000000001" + gen, resync, 400, "OPTIONAL_IE_INCORRECT", "/resynchronizationInfo"},

		"sdm, SUPI":                {"GET", "/nudm-sdm/v2/x/am-data", "", 400, "MANDATORY_IE_INCORRECT", "{supi}"},
		"sdm, unknown":             {"GET", "/nudm-sdm/v2/imsi-001010000000099/am-data", "", 404, "USER_NOT_FOUND", ""},
		"sdm, no dataset":          {"GET", "/nudm-sdm/v2/imsi-001010000000001", "", 400, "MANDATORY_QUERY_PARAM_MISSING", "query: dataset-names"},
		"sdm, subscribe":           {"POST", "/nudm-sdm/v2/imsi-001010000000001/sdm-subscriptions", "[", 400, "INVALID_MSG_FORMAT", ""},
		"uecm, unknown AMF reg.":   {"PUT", "/nudm-uecm/v1/imsi-001010000000099/registrations/amf-3gpp-access", `{"amfInstanceId":"a","guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"},"ratType":"NR","deregCallbackUri":"http://amf.example.org/x"}`, 404, "USER_NOT_FOUND", ""},
		"uecm, unknown PATCH":      {"PATCH", "/nudm-uecm/v1/imsi-001010000000099/registrations/amf-3gpp-access", `{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"}}`, 404, "USER_NOT_FOUND", ""},
		"uecm, unknown SMF reg.":   {"PUT", "/nudm-uecm/v1/imsi-001010000000099/registrations/smf-registrations/5", `{"smfInstanceId":"s","pduSessionId":5,"singleNssai":{"sst":1},"plmnId":{"mcc":"001","mnc":"01"}}`, 404, "USER_NOT_FOUND", ""},
		"uecm, no callback":        {"PUT", "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access", `{"amfInstanceId":"a"}`, 400, "MANDATORY_IE_MISSING", "/deregCallbackUri"},
		"uecm, SMF, no slice":      {"PUT", "/nudm-uecm/v1/imsi-001010000000001/registrations/smf-registrations/5", `{"smfInstanceId":"s","pduSessionId":5}`, 400, "MANDATORY_IE_MISSING", "/singleNssai"},
		"uecm, nothing registered": {"GET", "/nudm-uecm/v1/imsi-001010000000001/registrations", "", 404, "CONTEXT_NOT_FOUND", ""},
		"uecm, no GUAMI":           {"PUT", "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access", `{"amfInstanceId":"a","ratType":"NR","deregCallbackUri":"http://amf.example.org/x"}`, 400, "MANDATORY_IE_MISSING", "/guami"},
		"uecm, bad GUAMI":          {"PATCH", "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access", `{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"x"}}`, 400, "MANDATORY_IE_INCORRECT", "/guami"},
		"uecm, no context":         {"PATCH", "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access", `{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"020040"}}`, 404, "CONTEXT_NOT_FOUND", ""},
		"uecm, body":               {"PUT", "/nudm-uecm/v1/imsi-001010000000001/registrations/amf-3gpp-access", "[", 400, "INVALID_MSG_FORMAT", ""},
		"uecm, pduSessionId":       {"PUT", "/nudm-uecm/v1/imsi-001010000000001/registrations/smf-registrations/x", "{}", 400, "MANDATORY_IE_INCORRECT", "{pduSessionId}"},
		"udr, unknown":             {"GET", "/nudr-dr/v1/policy-data/ues/imsi-001010000000099/am-data", "", 404, "USER_NOT_FOUND", ""},
		"udr, ueId":                {"GET", "/nudr-dr/v1/policy-data/ues/x/sm-data", "", 400, "MANDATORY_IE_INCORRECT", "{ueId}"},
	} {
		req := httptest.NewRequest(c.method, "http://udm.example.org/", strings.NewReader(c.body))
		req.URL.Path, req.URL.RawQuery = c.path, ""
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var pd problemDetails
		if err := json.Unmarshal(rec.Body.Bytes(), &pd); err != nil {
			t.Errorf("%s: %d %v %s", name, rec.Code, err, rec.Body)
			continue
		}
		param := ""
		if len(pd.InvalidParams) > 0 {
			param = pd.InvalidParams[0].Param
		}
		if rec.Code != c.status || pd.Status != c.status || pd.Cause != c.cause || param != c.param {
			t.Errorf("%s: %d %+v, want %d %s %q", name, rec.Code, pd, c.status, c.cause, c.param)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s: Content-Type %q", name, ct)
		}
		if noStore := rec.Header().Get("Cache-Control") == "no-store"; noStore != (c.status == 501) {
			t.Errorf("%s: no-store %v", name, noStore)
		}
	}
}
