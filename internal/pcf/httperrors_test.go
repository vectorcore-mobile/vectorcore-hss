package pcf

import (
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
