package sbi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
)

// TS 29.500 §5.2.7.2 and §6.9.2.1.
func TestMountAPI(t *testing.T) {
	r := chi.NewRouter()
	ok := func(w http.ResponseWriter, r *http.Request) {
		if b, err := io.ReadAll(r.Body); err != nil || len(b) != 0 && string(b) != "{}" {
			t.Errorf("body %q, %v", b, err)
		}
		w.WriteHeader(204)
	}
	MountAPI(r, zap.NewNop(), "/napi/v1", "things/", []string{"GET", "POST", "PATCH", "DELETE"}, func(r chi.Router) {
		r.Post("/things", CheckBody(ok))
		r.Get("/things/{id}", CheckBody(ok))
		r.Patch("/things/{id}", CheckBody(ok))
		r.Patch("/things/{id}/lenient", CheckBody(ok, "application/json"))
	})
	r.Get("/health", ok)
	for _, ct := range []string{"application/x-www-form-urlencoded", ""} {
		req := httptest.NewRequest("POST", "/napi/v1/things", strings.NewReader(""))
		req.ContentLength = -1 // as with HTTP/2 without Content-Length
		req.Header.Set("Content-Type", ct)
		rec := httptest.NewRecorder()
		if r.ServeHTTP(rec, req); rec.Code != 204 {
			t.Errorf("empty body, %q: %d", ct, rec.Code)
		}
	}

	const merge = "application/merge-patch+json"
	for _, c := range []struct {
		method, path, contentType, encoding string
		status                              int
		cause, header, value                string
	}{
		{"POST", "/napi/v1/things", "application/json", "", 204, "", "", ""},
		{"POST", "/napi/v1/things", "Application/JSON; charset=utf-8", "identity", 204, "", "", ""},
		{"POST", "/napi/v1/things", "", "", 204, "", "", ""},
		{"POST", "/napi/v1/things", "text/plain", "", 415, "", "Accept-Patch", ""},
		{"POST", "/napi/v1/things", merge, "", 415, "", "", ""},
		{"POST", "/napi/v1/things", "application/json", "gzip", 415, "", "Accept-Encoding", "identity"},
		{"PATCH", "/napi/v1/things/1", merge, "", 204, "", "", ""},
		{"PATCH", "/napi/v1/things/1", "application/json", "", 415, "", "Accept-Patch", merge},
		{"PATCH", "/napi/v1/things/1", "application/json-patch+json", "", 415, "", "Accept-Patch", merge},
		{"PATCH", "/napi/v1/things/1/lenient", "application/json", "", 204, "", "", ""},
		{"PATCH", "/napi/v1/things/1/lenient", "text/plain", "", 415, "", "Accept-Patch", merge},
		{"GET", "/napi/v1/things/1", "text/plain", "", 204, "", "", ""},
		{"PUT", "/napi/v1/things/1", "", "", 501, "", "", ""},
		{"OPTIONS", "/napi/v1/things", "", "", 501, "", "", ""},
		{"DELETE", "/napi/v1/things", "", "", 405, "", "Allow", "POST"},
		{"GET", "/napi/v1/others", "", "", 404, "", "", ""},
		{"GET", "/napi/v1/things/1/parts", "", "", 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND", "", ""},
		{"GET", "/health", "", "", 204, "", "", ""},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
		if c.contentType != "" {
			req.Header.Set("Content-Type", c.contentType)
		}
		if c.encoding != "" {
			req.Header.Set("Content-Encoding", c.encoding)
		}
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		body := rec.Body.String()
		problem := rec.Header().Get("Content-Type") == "application/problem+json"
		if rec.Code != c.status || problem != (c.status >= 400 && c.status != 405) ||
			strings.Contains(body, "cause") != (c.cause != "") || !strings.Contains(body, c.cause) ||
			c.header != "" && rec.Header().Get(c.header) != c.value {
			t.Errorf("%s %s %q %q: %d %v %s", c.method, c.path, c.contentType, c.encoding, rec.Code, rec.Header(), body)
		}
	}
}
