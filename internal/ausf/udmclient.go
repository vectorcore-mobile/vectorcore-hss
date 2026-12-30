package ausf

// udmclient.go - Nudm_UEAuthentication (N13) consumer. Everything that is
// special to our own UDM is in this file; a standard UDM works too.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

const (
	udmTimeout     = 5 * time.Second
	maxUDMBodySize = 64 << 10
	authType5GAKA  = "5G_AKA"
	avType5GHEAKA  = "5G_HE_AKA"
)

// udmClient is what the AUSF needs of the UDM. Errors are *problem, ready for
// the AMF.
type udmClient interface {
	// generateAuthData gets a 5G HE AV (TS 29.503 §5.4.2.2.2).
	generateAuthData(ctx context.Context, supiOrSuci string, req authInfoRequest) (*heAV, error)
	// reportResult creates an AuthEvent (§5.4.2.3.2) and returns its id,
	// which is empty when the UDM gave none.
	reportResult(ctx context.Context, supi string, ev authEvent) (string, error)
	// removeResult removes a reported result (§5.4.2.3.3).
	removeResult(ctx context.Context, supi, eventID string, ev authEvent) error
}

// authInfoRequest is TS 29.503 table 6.3.6.2.2-1.
type authInfoRequest struct {
	ServingNetworkName    string      `json:"servingNetworkName"`
	AUSFInstanceID        string      `json:"ausfInstanceId"`
	ResynchronizationInfo *resyncInfo `json:"resynchronizationInfo,omitempty"`
	// CellCagInfo are the CAG identifiers of a CAG cell, for the check of the
	// UDM (TS 29.503 §5.4.2.2.2 step 2b).
	CellCagInfo []string `json:"cellCagInfo,omitempty"`
}

// resyncInfo is TS 29.503 table 6.3.6.2.6-1.
type resyncInfo struct {
	Rand string `json:"rand"`
	Auts string `json:"auts"`
}

// authInfoResult is TS 29.503 tables 6.3.6.2.3-1 and 6.3.6.2.5-1.
type authInfoResult struct {
	AuthType             string `json:"authType"`
	SUPI                 string `json:"supi"`
	AuthenticationVector *struct {
		AVType   string `json:"avType"`
		Rand     string `json:"rand"`
		XresStar string `json:"xresStar"`
		Autn     string `json:"autn"`
		Kausf    string `json:"kausf"`
	} `json:"authenticationVector"`
}

// authEvent is TS 29.503 table 6.3.6.2.7-1.
type authEvent struct {
	NFInstanceID       string `json:"nfInstanceId"`
	Success            bool   `json:"success"`
	TimeStamp          string `json:"timeStamp"`
	AuthType           string `json:"authType"`
	ServingNetworkName string `json:"servingNetworkName"`
	AuthRemovalInd     bool   `json:"authRemovalInd,omitempty"`
}

// heAV is a checked 5G HE AV with the SUPI it is for.
type heAV struct {
	supi                        string
	rand, autn, xresStar, kausf []byte
}

type sbiUDMClient struct {
	client     *sbi.Client
	tokens     *sbi.TokenClient // nil: requests have no access token
	apiRoot    string
	instanceID string
	log        *zap.Logger
}

// send does one request to the UDM and returns the status, the Location
// header and the body. An error means there is no usable answer.
func (c *sbiUDMClient) send(ctx context.Context, method, ueID, path string, body any) (int, string, []byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return 0, "", nil, newProblem(http.StatusInternalServerError, causeUnspecifiedNFFailure, "request to the UDM could not be built")
	}
	ctx, cancel := context.WithTimeout(ctx, udmTimeout)
	defer cancel()
	target := c.apiRoot + "/nudm-ueau/v1/" + url.PathEscape(ueID) + path
	build := func() (*http.Request, error) {
		req, err := c.client.NewRequestWithOptions(ctx, method, target, bytes.NewReader(payload), sbi.RequestOptions{
			RequesterNFType:       "AUSF",
			RequesterNFInstanceID: c.instanceID,
			TargetNFType:          "UDM",
			TargetServiceName:     "nudm-ueau",
		})
		if err != nil {
			return nil, newProblem(http.StatusInternalServerError, causeUnspecifiedNFFailure, "request to the UDM could not be built")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, application/problem+json")
		return req, nil
	}
	resp, err := c.do(ctx, build)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	if sbi.TokenRefused(resp) {
		// Not about the UE, so not AUTHENTICATION_REJECTED. No cause is
		// specific to it: UNSPECIFIED_NF_FAILURE (TS 29.500 table 5.2.7.2-1).
		return 0, "", nil, badAnswer("the UDM refused the access of the AUSF")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxUDMBodySize+1))
	if err != nil {
		return 0, "", nil, noAnswer()
	}
	if len(raw) > maxUDMBodySize {
		return 0, "", nil, badAnswer("answer of the UDM is too large")
	}
	return resp.StatusCode, resp.Header.Get("Location"), raw, nil
}

// do sends the request, with an access token if they are used.
func (c *sbiUDMClient) do(ctx context.Context, build func() (*http.Request, error)) (*http.Response, error) {
	if c.tokens == nil {
		req, err := build()
		if err != nil {
			return nil, err
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, noAnswer()
		}
		return resp, nil
	}
	resp, err := c.tokens.Do(ctx, "UDM", "nudm-ueau", build)
	var p *problem
	switch {
	case err == nil:
		return resp, nil
	case errors.As(err, &p):
		return nil, p
	case errors.Is(err, sbi.ErrNoToken):
		c.log.Error("ausf: no access token for the UDM", zap.Error(err))
		return nil, badAnswer("no access token for the UDM")
	case errors.Is(err, sbi.ErrNoAnswer):
		c.log.Error("ausf: no answer to the access token request", zap.Error(err))
	}
	return nil, noAnswer()
}

// noAnswer: TS 29.509 table 6.1.7.3-1, UPSTREAM_SERVER_ERROR, "No response is
// received from a remote peer, e.g. from the UDM".
func noAnswer() *problem {
	return newProblem(http.StatusGatewayTimeout, causeUpstreamServerError, "no answer from the UDM")
}

// badAnswer is an answer that breaks the schema: TS 29.500 §5.2.7.3, "the NF
// shall stop processing such response message and go to error handling".
// No cause is specific to it, so UNSPECIFIED_NF_FAILURE (table 5.2.7.2-1 NOTE 3).
func badAnswer(detail string) *problem {
	return newProblem(http.StatusInternalServerError, causeUnspecifiedNFFailure, detail)
}

func (c *sbiUDMClient) generateAuthData(ctx context.Context, supiOrSuci string, req authInfoRequest) (*heAV, error) {
	status, _, raw, err := c.send(ctx, http.MethodPost, supiOrSuci, "/security-information/generate-auth-data", req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, translateAuthDataError(status, raw)
	}
	return parseAuthInfoResult(raw, supiOrSuci)
}

func isSUCI(id string) bool { return strings.HasPrefix(id, "suci-") }

func parseAuthInfoResult(raw []byte, supiOrSuci string) (*heAV, error) {
	var res authInfoResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, badAnswer("answer of the UDM is not valid JSON")
	}
	if res.AuthType == "" {
		return nil, badAnswer("answer of the UDM has no authType")
	}
	if res.AuthType != authType5GAKA {
		// TS 29.509 table 6.1.7.3-1: AUTHENTICATION_REJECTED, "The user cannot
		// be authenticated with this authentication method". Only 5G AKA is
		// implemented.
		return nil, newProblem(http.StatusForbidden, causeAuthenticationRejected, "authentication method of the subscriber is not supported")
	}
	av := res.AuthenticationVector
	if av == nil || av.AVType != avType5GHEAKA {
		return nil, badAnswer("answer of the UDM has no 5G HE AV")
	}
	out := &heAV{supi: res.SUPI}
	for _, f := range []struct {
		dst  *[]byte
		hex  string
		size int
		name string
	}{
		{&out.rand, av.Rand, 16, "rand"},
		{&out.autn, av.Autn, 16, "autn"},
		{&out.xresStar, av.XresStar, 16, "xresStar"},
		{&out.kausf, av.Kausf, 32, "kausf"},
	} {
		b, err := hex.DecodeString(f.hex)
		if err != nil || len(b) != f.size {
			return nil, badAnswer(fmt.Sprintf("%s in the answer of the UDM is missing or malformed", f.name))
		}
		*f.dst = b
	}
	// TS 29.503 table 6.3.6.2.3-1: "SUPI shall be present if the request
	// contained the SUCI within the request URI".
	if isSUCI(supiOrSuci) {
		if !validUEID(out.supi) || isSUCI(out.supi) {
			return nil, badAnswer("answer of the UDM has no SUPI for the SUCI")
		}
		return out, nil
	}
	if out.supi != "" && out.supi != supiOrSuci {
		return nil, badAnswer("answer of the UDM is for another SUPI")
	}
	out.supi = supiOrSuci
	return out, nil
}

// translateAuthDataError maps an error of generate-auth-data to the AUSF's
// own (TS 29.503 table 6.3.7.3-1 to TS 29.509 table 6.1.7.3-1).
func translateAuthDataError(status int, raw []byte) *problem {
	var pd problem
	isJSON := json.Unmarshal(raw, &pd) == nil
	cause := pd.Cause
	switch cause {
	case causeUserNotFound:
		return newProblem(http.StatusNotFound, causeUserNotFound, "")
	case causeAuthenticationRejected, causeInvalidHNPublicKeyID, causeInvalidSchemeOutput:
		return newProblem(http.StatusForbidden, cause, "")
	case causeUnsupportedProtectionScheme:
		return newProblem(http.StatusNotImplemented, cause, "")
	case "UNSUPPORTED_AUTHENTICATION_METHOD":
		// Not one of the AUSF's causes; the nearest is AUTHENTICATION_REJECTED,
		// "cannot be authenticated with this authentication method".
		return newProblem(http.StatusForbidden, causeAuthenticationRejected, "")
	}
	if status == http.StatusBadRequest {
		// The parameters that came from the AMF are its errors, the others ours.
		for _, p := range pd.InvalidParams {
			switch {
			case strings.HasPrefix(p.Param, "{supi"):
				return badIE(causeMandatoryIEIncorrect, "/supiOrSuci", "not accepted by the UDM")
			case strings.HasPrefix(p.Param, "/resynchronizationInfo"):
				return badIE(causeOptionalIEIncorrect, "/resynchronizationInfo", "not accepted by the UDM")
			}
		}
	}

	switch {
	case status == http.StatusNotFound && isJSON && cause == "":
		// The only 404 of this operation; the cause is optional there.
		return newProblem(http.StatusNotFound, causeUserNotFound, "")
	case status == http.StatusForbidden:
		// TS 29.503 §5.4.2.2.2 step 2b: no subscription data, CAG, roaming.
		return newProblem(http.StatusForbidden, causeAuthenticationRejected, "")
	case status == http.StatusBadGateway, status == http.StatusServiceUnavailable, status == http.StatusGatewayTimeout:
		return noAnswer()
	case status >= 500:
		// TS 29.509 table 6.1.3.2.3.1-3: "If the error is due to a problem with
		// UDM not able to generate the requested AV".
		return newProblem(http.StatusInternalServerError, causeAVGenerationProblem, "")
	}
	return badAnswer(fmt.Sprintf("unexpected answer %d from the UDM", status))
}

func (c *sbiUDMClient) reportResult(ctx context.Context, supi string, ev authEvent) (string, error) {
	status, location, _, err := c.send(ctx, http.MethodPost, supi, "/auth-events", ev)
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", translateEventError(status)
	}
	return authEventID(location), nil
}

// authEventID returns the authEventId in the Location of a new AuthEvent. Only
// the id is used, and the URI is built again from the configured UDM: the host
// in it can be the SCP's.
func authEventID(location string) string {
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	const marker = "/auth-events/"
	i := strings.LastIndex(u.Path, marker)
	if i < 0 {
		return ""
	}
	if id := u.Path[i+len(marker):]; validUEID(id) {
		return id
	}
	return ""
}

func translateEventError(status int) *problem {
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return noAnswer()
	}
	return badAnswer(fmt.Sprintf("unexpected answer %d from the UDM", status))
}

// removeResult uses PUT with authRemovalInd, as TS 29.503 §5.4.2.3.3 defines.
// TS 29.509 §5.2.2.2.5 says the AUSF sends a DELETE, which the UDM does not
// have (operator decision 6, 2026-12-29).
func (c *sbiUDMClient) removeResult(ctx context.Context, supi, eventID string, ev authEvent) error {
	status, _, _, err := c.send(ctx, http.MethodPut, supi, "/auth-events/"+url.PathEscape(eventID), ev)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		// 404 DATA_NOT_FOUND: there is nothing left to remove.
		return nil
	}
	return translateEventError(status)
}

// validUEID refuses identifiers that would change the path of the request.
// Escaping is not enough: the SCP request is built from the decoded path.
func validUEID(id string) bool {
	return id != "" && id != "." && id != ".." && !strings.ContainsAny(id, "/\\") && strings.IndexFunc(id, func(r rune) bool { return r <= ' ' || r == 0x7f }) < 0
}
