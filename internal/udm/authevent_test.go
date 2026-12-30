package udm

import (
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const (
	authSUPI  = "imsi-001010000000001"
	authEvOK  = `{"nfInstanceId":"11111111-1111-4111-8111-111111111111","success":true,"timeStamp":"2026-01-02T03:04:05.678901+02:00","authType":"5G_AKA","servingNetworkName":"5G:mnc001.mcc001.3gppnetwork.org"}`
	authEvURL = "/nudm-ueau/v1/" + authSUPI + "/auth-events"
)

func newAuthTest(t *testing.T) (*chi.Mux, *gorm.DB) {
	t.Helper()
	s, db := newTestUDMServer(t)
	imsi := strings.TrimPrefix(authSUPI, "imsi-")
	if err := db.Create(&models.AUC{Ki: strings.Repeat("0", 32), OPc: strings.Repeat("0", 32), AMF: "8000", IMSI: &imsi}).Error; err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	s.mountRoutes(r)
	return r, db
}

func call(h *chi.Mux, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, "http://udm.example.org"+path, strings.NewReader(body)))
	return rec
}

func wantCause(t *testing.T, name string, rec *httptest.ResponseRecorder, status int, cause, param string) {
	t.Helper()
	var pd problemDetails
	json.Unmarshal(rec.Body.Bytes(), &pd)
	got := ""
	if len(pd.InvalidParams) > 0 {
		got = pd.InvalidParams[0].Param
	}
	if rec.Code != status || pd.Cause != cause || got != param {
		t.Errorf("%s: %d %s, want %d %s %q", name, rec.Code, rec.Body, status, cause, param)
	}
}

// TS 29.503 §5.4.2.3.2: one AuthEvent per UE per serving network, with a URI
// of its own.
func TestAuthEventStored(t *testing.T) {
	h, db := newAuthTest(t)
	rec := call(h, "POST", authEvURL, authEvOK)
	if rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	loc := rec.Header().Get("Location")
	if !regexp.MustCompile(`^http://udm\.example\.org` + authEvURL + `/[0-9a-f]{32}$`).MatchString(loc) {
		t.Errorf("Location %q", loc)
	}
	// The Open5GS AUSF needs the AuthEvent in the answer.
	var sent, got map[string]any
	json.Unmarshal([]byte(authEvOK), &sent)
	json.Unmarshal(rec.Body.Bytes(), &got)
	for k, v := range sent {
		if got[k] != v {
			t.Errorf("answer: %s is %v, want %v", k, got[k], v)
		}
	}

	var rows []models.AuthEvent
	db.Find(&rows)
	if len(rows) != 1 || !rows[0].Success || !strings.HasSuffix(loc, rows[0].AuthEventID) || rows[0].Timestamp.UTC().Format("2006-01-02T15:04:05") != "2026-01-02T01:04:05" {
		t.Fatalf("stored %+v", rows)
	}

	// A new result in the same network replaces it, one in another does not.
	rec = call(h, "POST", authEvURL, strings.Replace(authEvOK, "true", "false", 1))
	if rec.Code != 201 || rec.Header().Get("Location") == loc {
		t.Errorf("second result: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if rec = call(h, "POST", authEvURL, strings.Replace(authEvOK, "mnc001", "mnc002", 1)); rec.Code != 201 {
		t.Errorf("other network: %d", rec.Code)
	}
	rows = nil
	db.Order("serving_network_name").Find(&rows)
	if len(rows) != 2 || rows[0].Success || !rows[1].Success {
		t.Errorf("stored %+v", rows)
	}
}

func TestAuthEventRefused(t *testing.T) {
	h, db := newAuthTest(t)
	for _, m := range []string{"nfInstanceId", "success", "timeStamp", "authType", "servingNetworkName"} {
		wantCause(t, "no "+m, call(h, "POST", authEvURL, strings.Replace(authEvOK, `"`+m+`"`, `"x"`, 1)), 400, "MANDATORY_IE_MISSING", "/"+m)
	}
	wantCause(t, "no body", call(h, "POST", authEvURL, ""), 400, "INVALID_MSG_FORMAT", "")
	wantCause(t, "time", call(h, "POST", authEvURL, strings.Replace(authEvOK, "2026-01-02T", "2026-13-02T", 1)), 400, "MANDATORY_IE_INCORRECT", "/timeStamp")
	wantCause(t, "network", call(h, "POST", authEvURL, strings.Replace(authEvOK, "5G:mnc", "mnc", 1)), 400, "MANDATORY_IE_INCORRECT", "/servingNetworkName")
	wantCause(t, "SUPI", call(h, "POST", "/nudm-ueau/v1/x/auth-events", authEvOK), 400, "MANDATORY_IE_INCORRECT", "{supi}")
	wantCause(t, "user", call(h, "POST", "/nudm-ueau/v1/imsi-001010000000099/auth-events", authEvOK), 404, "USER_NOT_FOUND", "")
	var n int64
	if db.Model(&models.AuthEvent{}).Count(&n); n != 0 {
		t.Errorf("%d results stored", n)
	}
}

// TS 29.503 §5.4.2.3.3.
func TestAuthEventRemoval(t *testing.T) {
	h, db := newAuthTest(t)
	const removal = `{"authRemovalInd":true,` // before the members of an AuthEvent
	path := func() string {
		rec := call(h, "POST", authEvURL, authEvOK)
		return strings.TrimPrefix(rec.Header().Get("Location"), "http://udm.example.org")
	}
	success := func() bool {
		var row models.AuthEvent
		db.Take(&row)
		return row.Success
	}
	body := strings.Replace(authEvOK, "{", removal, 1)
	old := path()
	current := path()

	wantCause(t, "older result", call(h, "PUT", old, body), 404, "DATA_NOT_FOUND", "")
	wantCause(t, "other network", call(h, "PUT", current, strings.Replace(body, "mnc001", "mnc002", 1)), 404, "DATA_NOT_FOUND", "")
	wantCause(t, "other user", call(h, "PUT", strings.Replace(current, "0001/", "0002/", 1), body), 404, "DATA_NOT_FOUND", "")
	wantCause(t, "no indication", call(h, "PUT", current, authEvOK), 400, "MANDATORY_IE_MISSING", "/authRemovalInd")
	wantCause(t, "false", call(h, "PUT", current, strings.Replace(body, "true", "false", 1)), 400, "MANDATORY_IE_INCORRECT", "/authRemovalInd")
	wantCause(t, "no event", call(h, "PUT", current, `{"authRemovalInd":true}`), 400, "MANDATORY_IE_MISSING", "/nfInstanceId")
	if !success() {
		t.Fatal("removed by a refused request")
	}
	if rec := call(h, "PUT", current, body); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Errorf("removal: %d %s", rec.Code, rec.Body)
	}
	if success() {
		t.Error("the result is still there")
	}
}

// A registration of a known subscriber, also a repeated one, is still taken.
func TestRegistrationsOfKnownSubscriber(t *testing.T) {
	h, db := newAuthTest(t)
	const reg = "/nudm-uecm/v1/" + authSUPI + "/registrations/"
	for range 2 {
		for path, body := range map[string]string{
			"amf-3gpp-access":     `{"amfInstanceId":"amf-1"}`,
			"smf-registrations/5": `{"smfInstanceId":"smf-1","dnn":"internet"}`,
		} {
			if rec := call(h, "PUT", reg+path, body); rec.Code != 201 {
				t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
			}
		}
	}
	var sub models.Subscriber
	var sessions int64
	db.Where("imsi = ?", strings.TrimPrefix(authSUPI, "imsi-")).Take(&sub)
	db.Model(&models.ServingPDUSession{}).Count(&sessions)
	if sub.ServingAMFInstanceID == nil || *sub.ServingAMFInstanceID != "amf-1" || sessions != 1 {
		t.Errorf("AMF %v, %d sessions", sub.ServingAMFInstanceID, sessions)
	}
}
