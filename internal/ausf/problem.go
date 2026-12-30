package ausf

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Application errors of TS 29.509 table 6.1.7.3-1.
const (
	causeServingNetworkNotAuthorized = "SERVING_NETWORK_NOT_AUTHORIZED"
	causeAuthenticationRejected      = "AUTHENTICATION_REJECTED"
	causeInvalidHNPublicKeyID        = "INVALID_HN_PUBLIC_KEY_IDENTIFIER"
	causeInvalidSchemeOutput         = "INVALID_SCHEME_OUTPUT"
	causeContextNotFound             = "CONTEXT_NOT_FOUND"
	causeUserNotFound                = "USER_NOT_FOUND"
	causeUpstreamServerError         = "UPSTREAM_SERVER_ERROR"
	causeAVGenerationProblem         = "AV_GENERATION_PROBLEM"
	causeUnsupportedProtectionScheme = "UNSUPPORTED_PROTECTION_SCHEME"
)

// Common errors of TS 29.500 table 5.2.7.2-1.
const (
	causeInvalidMsgFormat      = "INVALID_MSG_FORMAT"
	causeMandatoryIEMissing    = "MANDATORY_IE_MISSING"
	causeMandatoryIEIncorrect  = "MANDATORY_IE_INCORRECT"
	causeOptionalIEIncorrect   = "OPTIONAL_IE_INCORRECT"
	causeInsufficientResources = "INSUFFICIENT_RESOURCES"
	causeUnspecifiedNFFailure  = "UNSPECIFIED_NF_FAILURE"
)

// invalidParam is the TS 29.571 InvalidParam. Param is a JSON Pointer for an
// attribute of the body, or "header: " and the name of an HTTP header
// (table 5.2.4.6-1).
type invalidParam struct {
	Param  string `json:"param"`
	Reason string `json:"reason,omitempty"`
}

// problem is the TS 29.571 ProblemDetails, and the error type of the AUSF.
type problem struct {
	Title         string         `json:"title,omitempty"`
	Status        int            `json:"status"`
	Detail        string         `json:"detail,omitempty"`
	Cause         string         `json:"cause,omitempty"`
	InvalidParams []invalidParam `json:"invalidParams,omitempty"`
}

func (p *problem) Error() string {
	return fmt.Sprintf("%d %s: %s", p.Status, p.Cause, p.Detail)
}

func newProblem(status int, cause, detail string) *problem {
	return &problem{Title: http.StatusText(status), Status: status, Cause: cause, Detail: detail}
}

// badIE is a 400 for one IE. TS 29.500 table 5.2.7.2-1 NOTE 1: invalidParams
// "shall be included ... indicating unsupported, missing or incorrect IE(s)".
func badIE(cause, param, reason string) *problem {
	p := newProblem(http.StatusBadRequest, cause, reason)
	p.InvalidParams = []invalidParam{{Param: param, Reason: reason}}
	return p
}

func writeProblem(w http.ResponseWriter, p *problem) {
	writeJSON(w, p.Status, "application/problem+json", p)
}

func writeJSON(w http.ResponseWriter, status int, contentType string, v any) {
	w.Header().Set("Content-Type", contentType)
	// The answers hold vectors and keys, and the 501 "shall not be cached"
	// (TS 29.509 table 6.1.3.2.3.1-3).
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v) //nolint:errcheck // the peer is gone
}
