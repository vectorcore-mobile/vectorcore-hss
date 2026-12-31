package sbi

import (
	"bufio"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
)

// MountAPI mounts one 5GC SBI API at base (/{apiName}/{apiVersion}) with the
// HTTP errors of TS 29.500 §5.2.7.2. methods are those of any resource of the
// API in its specification. varPrefix is the fixed part of the resource URIs up
// to the first variable part, e.g. "app-sessions/". The routes are relative to
// base.
//
// Every route of our services is mounted here, so this is also where the client
// certificate is checked, before anything else.
func MountAPI(r chi.Router, log *zap.Logger, base, varPrefix string, methods []string, routes func(chi.Router)) {
	api := chi.NewRouter()
	api.Use(func(next http.Handler) http.Handler { return checkConsumer(serviceName(base), log, next) })
	// "A request using an HTTP method which is not supported by any resource of
	// a given 5GC SBI API shall be rejected with the HTTP status code "501 Not
	// Implemented"." A method that only another resource has gets 405 with
	// Allow from the router.
	api.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !slices.Contains(methods, r.Method) {
				writeHTTPProblem(w, http.StatusNotImplemented, "", "no resource of this API has the method")
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	// Table 5.2.7.2-1: RESOURCE_URI_STRUCTURE_NOT_FOUND if "a fixed part after
	// the first variable part" is unknown; before it (NOTE 5) there is no cause.
	api.NotFound(func(w http.ResponseWriter, r *http.Request) {
		cause := ""
		if rest, ok := strings.CutPrefix(r.URL.Path, base+"/"+varPrefix); ok && strings.Contains(rest, "/") {
			cause = "RESOURCE_URI_STRUCTURE_NOT_FOUND"
		}
		writeHTTPProblem(w, http.StatusNotFound, cause, "no such resource")
	})
	routes(api)
	r.Mount(base, api)
	// Outside the mounted APIs. Table 5.2.7.2-1, INVALID_API: "The HTTP request
	// contains an unsupported API name or API version in the URI."
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeHTTPProblem(w, http.StatusBadRequest, "INVALID_API", "no such API name or version")
	})
}

const mergePatch = "application/merge-patch+json"

// CheckBody refuses a body in a format the APIs do not have: "If the received
// HTTP request contains unsupported payload format, the NF shall reject the
// HTTP request with the HTTP status code "415 Unsupported Media Type"" (TS
// 29.500 §5.2.7.2). That is JSON for POST and PUT, and JSON Merge Patch for
// PATCH; also are types to take besides. Without a Content-Type the body
// itself decides (NOTE 3).
func CheckBody(next http.HandlerFunc, also ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := "application/json"
		switch r.Method {
		case http.MethodPost, http.MethodPut:
		case http.MethodPatch:
			want = mergePatch
		default:
			next(w, r)
			return
		}
		// Without a body there is no format to refuse. The delete of a
		// Kamailio P-CSCF is an empty POST with the default type of curl,
		// application/x-www-form-urlencoded.
		body := bufio.NewReader(r.Body)
		if _, err := body.Peek(1); err == io.EOF {
			next(w, r)
			return
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{body, r.Body}
		if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			// §6.9.2.1: with "an "Accept-Encoding" header in the response
			// indicating the supported encodings".
			w.Header().Set("Accept-Encoding", "identity")
			writeHTTPProblem(w, http.StatusUnsupportedMediaType, "", "Content-Encoding is not supported")
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != want && !slices.Contains(also, mt) {
				if want == mergePatch {
					// §5.2.7.2: "the NF shall include the Accept-Patch header
					// field set to the value of supported patch document media
					// types".
					w.Header().Set("Accept-Patch", mergePatch)
				}
				writeHTTPProblem(w, http.StatusUnsupportedMediaType, "", "Content-Type is not "+want)
				return
			}
		}
		next(w, r)
	}
}

func writeHTTPProblem(w http.ResponseWriter, status int, cause, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(struct {
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail"`
		Cause  string `json:"cause,omitempty"`
	}{http.StatusText(status), status, detail, cause})
}
