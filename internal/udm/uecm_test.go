package udm

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const regURL = "/nudm-uecm/v1/" + authSUPI + "/registrations"

func amfBody(amfID, more string) string {
	return `{"guami":{"plmnId":{"mcc":"001","mnc":"01"},"amfId":"` + amfID + `"}` + more + `}`
}

// TS 29.503 tables 6.2.3.2.3.1-3, -4 and 6.2.3.5.2.1-3, -4: 201 with the
// registration and Location, then 200 with the registration.
func TestRegistrationAnswers(t *testing.T) {
	h, db := newAuthTest(t)
	for path, body := range map[string]string{
		"/amf-3gpp-access":     amfBody("020040", `,"amfInstanceId":"amf-1","ratType":"NR","deregCallbackUri":"http://amf.example.org/x","supportedFeatures":"3"`),
		"/smf-registrations/5": `{"smfInstanceId":"smf-1","pduSessionId":5,"singleNssai":{"sst":1},"dnn":"internet","plmnId":{"mcc":"001","mnc":"01"}}`,
	} {
		var sent map[string]any
		json.Unmarshal([]byte(body), &sent)
		delete(sent, "supportedFeatures")
		want, _ := json.Marshal(sent)
		for i, status := range []int{201, 200} {
			rec := call(h, "PUT", regURL+path, body)
			loc := ""
			if status == 201 {
				loc = "http://udm.example.org" + regURL + path
			}
			var got any
			json.Unmarshal(rec.Body.Bytes(), &got)
			gotJSON, _ := json.Marshal(got)
			if rec.Code != status || rec.Header().Get("Location") != loc || string(gotJSON) != string(want) ||
				rec.Header().Get("Content-Type") != "application/json" {
				t.Errorf("%s, PUT %d: %d %v %s", path, i+1, rec.Code, rec.Header(), rec.Body)
			}
		}
	}
	var sessions int64
	db.Model(&models.ServingPDUSession{}).Count(&sessions)
	if sessions != 1 {
		t.Errorf("%d sessions", sessions)
	}
}

// TS 29.503 §5.3.2.4.2 and table 6.2.6.2.7-1.
func TestAMFPurge(t *testing.T) {
	h, db := newAuthTest(t)
	const amf = regURL + "/amf-3gpp-access"
	purged := func(want bool) {
		t.Helper()
		var sub models.Subscriber
		db.Where("imsi = ?", strings.TrimPrefix(authSUPI, "imsi-")).Take(&sub)
		if got := sub.ServingAMFPurged != nil && *sub.ServingAMFPurged; got != want {
			t.Errorf("purged %v, want %v", got, want)
		}
		if deref(sub.ServingAMF) != "001-01-020040" || deref(sub.ServingAMFInstanceID) != "amf-1" || sub.ServingAMFTimestamp == nil {
			t.Errorf("the registration changed: %v %v", deref(sub.ServingAMF), deref(sub.ServingAMFInstanceID))
		}
		if got := strings.Contains(call(h, "GET", regURL, "").Body.String(), `"purgeFlag":true`); got != want {
			t.Errorf("GET: purgeFlag %v, want %v", got, want)
		}
	}
	register := func() {
		t.Helper()
		if rec := call(h, "PUT", amf, amfBody("020040", `,"amfInstanceId":"amf-1"`)); rec.Code/100 != 2 {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	register()
	purged(false)

	// Another PLMN, AMF region or AMF set.
	for name, body := range map[string]string{
		"PLMN":   strings.Replace(amfBody("020040", `,"purgeFlag":true`), `"mnc":"01"`, `"mnc":"02"`, 1),
		"region": amfBody("030040", `,"purgeFlag":true`),
		"set":    amfBody("020080", `,"purgeFlag":true`),
	} {
		wantCause(t, name, call(h, "PATCH", amf, body), 403, "INVALID_GUAMI", "")
		purged(false)
	}

	if rec := call(h, "PATCH", amf, amfBody("020040", `,"pei":"imei-356175060123456"`)); rec.Code != 204 {
		t.Errorf("PEI: %d %s", rec.Code, rec.Body)
	}
	purged(false)
	// The AMF Pointer (the last 6 bits) does not count.
	if rec := call(h, "PATCH", amf, amfBody("020041", `,"purgeFlag":true`)); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Errorf("purge: %d %s", rec.Code, rec.Body)
	}
	purged(true)
	register()
	purged(false)
}

// TS 29.500 §5.2.7.2, for each API of the UDM and UDR.
func TestHTTPErrors(t *testing.T) {
	h, _ := newAuthTest(t)
	for _, c := range []struct {
		method, path, contentType string
		status                    int
		cause                     string
	}{
		{"POST", "/nudm-ueau/v1/" + authSUPI + "/auth-events", "text/plain", 415, ""},
		{"DELETE", "/nudm-ueau/v2/" + authSUPI + "/auth-events", "", 501, ""},
		{"POST", "/nudm-sdm/v2/" + authSUPI + "/sdm-subscriptions", "text/plain", 415, ""},
		{"GET", "/nudm-sdm/v1/" + authSUPI + "/none", "", 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND"},
		{"PUT", regURL + "/amf-3gpp-access", "application/merge-patch+json", 415, ""},
		{"PATCH", regURL + "/amf-3gpp-access", "application/json-patch+json", 415, ""},
		// DEV-026 and the type of the specification: both reach the handler.
		{"PATCH", regURL + "/amf-3gpp-access", "application/json", 404, "CONTEXT_NOT_FOUND"},
		{"PATCH", regURL + "/amf-3gpp-access", "application/merge-patch+json", 404, "CONTEXT_NOT_FOUND"},
		{"GET", regURL + "/amf-3gpp-access", "", 405, ""},
		{"GET", "/nudr-dr/v1/policy-data/ues/" + authSUPI + "/none", "", 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND"},
		{"GET", "/nudr-dr/v1/subscription-data", "", 404, ""},
		{"OPTIONS", "/nudr-dr/v1/policy-data/ues/" + authSUPI + "/am-data", "", 501, ""},
		{"GET", "/nudr-dr/v2/policy-data/ues/" + authSUPI + "/am-data", "", 200, ""},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(amfBody("020040", "")))
		req.Header.Set("Content-Type", c.contentType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		wantCause(t, c.method+" "+c.path+" "+c.contentType, rec, c.status, c.cause, "")
	}
}
