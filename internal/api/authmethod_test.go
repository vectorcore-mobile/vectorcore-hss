package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// authentication_method is optional, has two values, and an update without it
// keeps what is there.
func TestAUCAuthenticationMethod(t *testing.T) {
	s := newTestServer(t)
	r := chi.NewRouter()
	registerAUCRoutes(s, humachi.New(r, huma.DefaultConfig("test", "1")))
	const keys = `"ki":"00000000000000000000000000000000","opc":"00000000000000000000000000000000","amf":"8000"`
	for _, tc := range []struct {
		method, path, body string
		want               int
		stored             string // of AUC 1 afterwards
	}{
		{"POST", "", `{` + keys + `,"imsi":"001010000000001"}`, 201, ""},
		{"PUT", "/1", `{"authentication_method":"EAP_AKA_PRIME"}`, 200, "EAP_AKA_PRIME"},
		{"PUT", "/1", `{"batch_name":"x"}`, 200, "EAP_AKA_PRIME"},
		{"PUT", "/1", `{"authentication_method":"EAP_TLS"}`, 422, "EAP_AKA_PRIME"},
		{"PUT", "/1", `{"authentication_method":"5G_AKA"}`, 200, "5G_AKA"},
		{"POST", "", `{` + keys + `,"imsi":"001010000000002","authentication_method":"EAP_AKA_PRIME"}`, 201, "5G_AKA"},
		{"POST", "", `{` + keys + `,"imsi":"001010000000003","authentication_method":"x"}`, 422, "5G_AKA"},
	} {
		req := httptest.NewRequest(tc.method, "/subscriber/auc"+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var a models.AUC
		if err := s.db.First(&a, 1).Error; err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.want || ptrStr(a.AuthenticationMethod) != tc.stored {
			t.Errorf("%s %s: %d, stored %q", tc.method, tc.body, rec.Code, ptrStr(a.AuthenticationMethod))
		}
	}
}
