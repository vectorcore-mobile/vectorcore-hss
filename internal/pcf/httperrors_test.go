package pcf

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TS 29.500 §5.2.7.2, for each API of the PCF.
func TestHTTPErrors(t *testing.T) {
	l := newN5Lab(t)
	const sm, am = "/npcf-smpolicycontrol/v1/sm-policies", "/npcf-am-policy-control/v1/policies"
	for _, c := range []struct {
		method, path, contentType string
		status                    int
		header, value, body       string
	}{
		{"POST", sm, "text/plain", 415, "", "", ""},
		{"PATCH", sm + "/x", "", 501, "", "", ""},
		{"GET", sm + "/x/none", "", 404, "", "", "RESOURCE_URI_STRUCTURE_NOT_FOUND"},
		{"POST", am, "text/plain", 415, "", "", ""},
		{"PUT", am + "/x", "", 501, "", "", ""},
		{"DELETE", am, "", 405, "Allow", "POST", ""},
		{"POST", appSessionsPath, "text/plain", 415, "", "", ""},
		{"PATCH", appSessionsPath + "/x", "application/json", 415, "Accept-Patch", "application/merge-patch+json", ""},
		{"OPTIONS", appSessionsPath, "", 501, "", "", ""},
	} {
		code, hdr, raw := l.do(c.method, c.path, c.contentType, "{}")
		if code != c.status || c.header != "" && hdr.Get(c.header) != c.value || !strings.Contains(string(raw), c.body) ||
			code != http.StatusMethodNotAllowed && hdr.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s %q: %d %v %s", c.method, c.path, c.contentType, code, hdr, raw)
		}
	}
}

// The Kamailio P-CSCF ends a call with an empty POST and curl's default type.
func TestN5DeleteOfKamailio(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.createAppSession("mo_invite.json")
	l.expectSMF()
	if code, _, raw := l.do(http.MethodPost, appSessionsPath+"/"+id+"/delete", "application/x-www-form-urlencoded", ""); code != http.StatusNoContent {
		t.Errorf("delete: %d %s", code, raw)
	}
}

const amPolicyRequest = `{"supi":"imsi-001010000000001","notificationUri":"http://amf.example.org/x","suppFeat":"0"}`

// TS 29.512 §5.7.3, TS 29.507 §5.7.3 and TS 29.500 table 5.2.7.2-1.
func TestPolicyErrors(t *testing.T) {
	l := newN5Lab(t)
	const sm, am = "/npcf-smpolicycontrol/v1/sm-policies", "/npcf-am-policy-control/v1/policies"
	smID := strings.TrimPrefix(l.createSMPolicy(ueA, "ims", "/smf"), l.pcfURL)
	code, hdr, raw := l.do("POST", am, "application/json", amPolicyRequest)
	if code != 201 {
		t.Fatalf("AM policy: %d %s", code, raw)
	}
	amID := strings.TrimPrefix(hdr.Get("Location"), l.pcfURL)

	for _, c := range []struct {
		method, path, body string
		status             int
		cause, params      string
	}{
		{"POST", sm, `{`, 400, "INVALID_MSG_FORMAT", ""},
		{"POST", sm, `{"supi":"imsi-001010000000001","dnn":"ims","pduSessionId":5}`, 400, "MANDATORY_IE_MISSING", "/pduSessionType /notificationUri /sliceInfo"},
		{"POST", smID + "/update", `[`, 400, "INVALID_MSG_FORMAT", ""},
		{"POST", sm + "/x/update", `{}`, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"POST", sm + "/x/delete", `{}`, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"GET", sm + "/x", ``, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"POST", am, `no JSON`, 400, "INVALID_MSG_FORMAT", ""},
		{"POST", am, `{}`, 400, "MANDATORY_IE_MISSING", "/notificationUri /supi /suppFeat"},
		{"POST", am, strings.Replace(amPolicyRequest, "0001", "0099", 1), 400, "USER_UNKNOWN", ""},
		{"POST", amID + "/update", `[]`, 400, "INVALID_MSG_FORMAT", ""},
		{"POST", am + "/x/update", `{}`, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"GET", am + "/x", ``, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"DELETE", am + "/x", ``, 404, "POLICY_ASSOCIATION_NOT_FOUND", ""},
		{"POST", appSessionsPath, `{"ascReqData":{"suppFeat":"0"}}`, 400, "MANDATORY_IE_MISSING", "/ascReqData/notifUri"},
		{"POST", appSessionsPath, `{"ascReqData":{"notifUri":"http://af.example.org/x"}}`, 400, "MANDATORY_IE_MISSING", "/ascReqData/suppFeat"},
		{"POST", sm, `{"supi":"imsi-001010000000001","dnn":"ims","pduSessionType":"IPV4","sliceInfo":{"sst":1},"notificationUri":"http://smf.example.org/x"}`, 400, "MANDATORY_IE_MISSING", "/pduSessionId"},
	} {
		code, hdr, raw := l.do(c.method, c.path, "application/json", c.body)
		var p struct {
			Title, Cause  string
			Status        int
			InvalidParams []struct{ Param string }
		}
		json.Unmarshal(raw, &p)
		var params []string
		for _, ip := range p.InvalidParams {
			params = append(params, ip.Param)
		}
		if code != c.status || p.Status != c.status || p.Cause != c.cause || p.Title == "" || strings.Join(params, " ") != c.params ||
			hdr.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, code, raw)
		}
	}

	// Present, with a value the types of TS 29.571 allow: no features, and PDU
	// session 0.
	for path, body := range map[string]string{
		am:              strings.Replace(amPolicyRequest, `"suppFeat":"0"`, `"suppFeat":""`, 1),
		sm:              `{"supi":"imsi-001010000000001","dnn":"ims","pduSessionId":0,"pduSessionType":"IPV4","sliceInfo":{"sst":1},"notificationUri":"http://smf.example.org/x"}`,
		appSessionsPath: `{"ascReqData":{"notifUri":"http://af.example.org/x","suppFeat":"","ueIpv4":"` + ueA + `"}}`,
	} {
		if code, _, raw := l.do("POST", path, "application/json", body); code != 201 {
			t.Errorf("%s %s: %d %s", path, body, code, raw)
		}
	}

	if code, _, raw := l.do("POST", amID+"/update", "application/json", `{"triggers":["LOC_CH"]}`); code != 200 ||
		strings.TrimSpace(string(raw)) != `{"resourceUri":"`+l.pcfURL+amID+`"}` {
		t.Errorf("AM update: %d %s", code, raw)
	}
	if code, _, _ := l.do("DELETE", amID, "", ""); code != 204 {
		t.Errorf("AM delete: %d", code)
	}
}
