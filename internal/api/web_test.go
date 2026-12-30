package api

import (
	"net/http/httptest"
	"regexp"
	"testing"
)

// A page of the UI can be opened and reloaded by its address: every path that
// is not a file gets index.html, without a redirect.
func TestUIPages(t *testing.T) {
	get := func(path string) (int, string, string) {
		rec := httptest.NewRecorder()
		uiHandler().ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code, rec.Header().Get("Content-Type"), rec.Body.String()
	}
	_, _, index := get("/ui/")
	asset := regexp.MustCompile(`/ui/assets/[^"]+\.js`).FindString(index)
	if asset == "" {
		t.Fatal("no script in index.html")
	}
	for _, path := range []string{"/ui", "/ui/subscribers", "/ui/nothing/here"} {
		if code, ctype, body := get(path); code != 200 || ctype != "text/html; charset=utf-8" || body != index {
			t.Errorf("%s: %d %s", path, code, ctype)
		}
	}
	if code, _, body := get(asset); code != 200 || body == index {
		t.Errorf("%s: %d", asset, code)
	}
}
