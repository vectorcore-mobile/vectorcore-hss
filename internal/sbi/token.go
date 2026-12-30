package sbi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// token.go -- OAuth2 access tokens for our requests to other NFs, as NF service
// consumer (Nnrf_AccessToken, TS 29.510 §5.4).

// ErrNoAnswer is in the error if a peer did not answer, as against one that
// refused.
var ErrNoAnswer = errors.New("no answer")

// ErrNoToken is in the error if the NRF answered but gave no usable token.
var ErrNoToken = errors.New("no access token")

const maxTokenAnswer = 64 << 10

// TokenClient gets access tokens from the NRF and keeps them: "Stored tokens
// may be re-used for accessing service(s) from NF Service Producer NF type
// listed in claims (scope, audience) during their validity time" (TS 33.501
// §13.4.1.1.2, 1a step 3). Tokens must never be logged.
type TokenClient struct {
	client     *Client
	nrf        string
	nfType     string
	instanceID string
	now        func() time.Time

	mu     sync.Mutex
	tokens map[tokenKey]*tokenEntry
}

type tokenKey struct{ targetNFType, scope string }

type tokenEntry struct {
	turn    chan struct{} // held by the one that uses the fields or asks the NRF
	token   string
	expires time.Time
}

func NewTokenClient(client *Client, nrfAddress, nfType, instanceID string) *TokenClient {
	return &TokenClient{
		client:     client,
		nrf:        strings.TrimRight(nrfAddress, "/"),
		nfType:     nfType,
		instanceID: instanceID,
		now:        time.Now,
		tokens:     make(map[tokenKey]*tokenEntry),
	}
}

// Do sends the request that build makes, with an access token for the service
// scope of any NF of type targetNFType. build is called again for a second try.
//
// The token is for the NF type, so that it is valid for every instance that is
// selected, also by an SCP (TS 29.500 §6.10.11.3).
func (t *TokenClient) Do(ctx context.Context, targetNFType, scope string, build func() (*http.Request, error)) (*http.Response, error) {
	used := ""
	for {
		token, err := t.get(ctx, tokenKey{targetNFType, scope}, used)
		if err != nil {
			return nil, err
		}
		req, err := build()
		if err != nil {
			return nil, err
		}
		// TS 29.500 §6.7.3: the token goes "as a "Bearer" token" into "the
		// Authorization header".
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := t.client.Do(req)
		if err != nil || used != "" || !TokenRefused(resp) {
			return resp, err
		}
		// §6.7.3: after a refusal "it shall not repeat the same request [...]
		// with an access token that has been already used. The NF service
		// consumer may repeat the same request with a new OAuth 2.0 access
		// token". Once.
		resp.Body.Close()
		used = token
	}
}

// TokenRefused reports whether a producer refused the access token, or wants
// one: "401 Unauthorized" or "403 Forbidden" "with a "WWW-Authenticate" header
// containing "Bearer" as the scheme" (TS 29.500 §6.7.3).
func TokenRefused(resp *http.Response) bool {
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		return false
	}
	return slices.ContainsFunc(resp.Header.Values("WWW-Authenticate"), func(v string) bool {
		scheme, _, _ := strings.Cut(strings.TrimSpace(v), " ")
		return strings.EqualFold(scheme, "Bearer")
	})
}

// get returns a stored token that is not refused, or a new one.
func (t *TokenClient) get(ctx context.Context, key tokenKey, refused string) (string, error) {
	t.mu.Lock()
	e := t.tokens[key]
	if e == nil {
		e = &tokenEntry{turn: make(chan struct{}, 1)}
		t.tokens[key] = e
	}
	t.mu.Unlock()

	// Requests that come at the same time ask the NRF once.
	select {
	case e.turn <- struct{}{}:
		defer func() { <-e.turn }()
	case <-ctx.Done():
		return "", fmt.Errorf("access token: %w: %w", ErrNoAnswer, ctx.Err())
	}
	if e.token != "" && e.token != refused && t.now().Before(e.expires) {
		return e.token, nil
	}
	e.token = ""
	token, expires, err := t.request(ctx, key)
	if err == nil && token == refused {
		err = errors.New("the NRF gave the token again that was refused")
	}
	if errors.Is(err, ErrNoAnswer) {
		return "", fmt.Errorf("access token: %w", err)
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNoToken, err)
	}
	e.token, e.expires = token, expires
	return token, nil
}

// request is the Access Token Request of TS 29.510 §5.4.2.2.1, for an NF type
// and not for a specific NF.
func (t *TokenClient) request(ctx context.Context, key tokenKey) (string, time.Time, error) {
	// Table 6.3.5.2.2-1 NOTE 1: "encoded using x-www-form-urlencoded format".
	form := url.Values{
		"grant_type":   {"client_credentials"},
		"nfInstanceId": {t.instanceID},
		"nfType":       {t.nfType},
		"targetNfType": {key.targetNFType},
		"scope":        {key.scope},
	}
	req, err := t.client.NewRequestWithOptions(ctx, http.MethodPost, t.nrf+"/oauth2/token", strings.NewReader(form.Encode()), RequestOptions{
		RequesterNFType:       t.nfType,
		RequesterNFInstanceID: t.instanceID,
		TargetNFType:          "NRF",
		TargetServiceName:     "nnrf-oauth2",
	})
	if err != nil {
		return "", time.Time{}, err
	}
	// TS 29.500 §6.7.3: "there is no "Authorization" HTTP request header in
	// the access token request".
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json, application/problem+json")
	sent := t.now()
	resp, err := t.client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w from the NRF: %w", ErrNoAnswer, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenAnswer+1))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("%w from the NRF: %w", ErrNoAnswer, err)
	}
	var rsp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   *int64 `json:"expires_in"`
		Scope       string `json:"scope"`
		Error       string `json:"error"`
	}
	jsonErr := json.Unmarshal(raw, &rsp)
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return "", time.Time{}, fmt.Errorf("%w from the NRF: status %d", ErrNoAnswer, resp.StatusCode)
	default: // 400 with AccessTokenErr
		return "", time.Time{}, fmt.Errorf("the NRF refused it: status %d, error %.64q", resp.StatusCode, rsp.Error)
	}
	switch {
	case jsonErr != nil || len(raw) > maxTokenAnswer:
		return "", time.Time{}, errors.New("the answer of the NRF is not AccessTokenRsp")
	case !strings.EqualFold(rsp.TokenType, "Bearer") || rsp.AccessToken == "" || strings.ContainsFunc(rsp.AccessToken, func(r rune) bool { return r <= ' ' || r >= 0x7f }):
		return "", time.Time{}, errors.New("the answer of the NRF has no Bearer token")
	case rsp.Scope != "" && !slices.Contains(strings.Fields(rsp.Scope), key.scope):
		// Table 6.3.5.2.3-1: scope "shall be present if it is different than
		// the scope included in the access token request".
		return "", time.Time{}, fmt.Errorf("the NRF did not grant the scope %s", key.scope)
	}
	return rsp.AccessToken, tokenExpiry(rsp.AccessToken, rsp.ExpiresIn, sent), nil
}

// tokenExpiry takes expires_in, "the number of seconds after which the access
// token is considered to be expired" (table 6.3.5.2.3-1), else the mandatory
// claim exp (table 6.3.5.2.4-1). Without either the token is used once.
func tokenExpiry(token string, expiresIn *int64, sent time.Time) time.Time {
	if expiresIn != nil {
		return sent.Add(time.Duration(min(*expiresIn, math.MaxInt32)) * time.Second)
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if parts := strings.Split(token, "."); len(parts) == 3 && decodeJWTPart(parts[1], &claims) == nil && claims.Exp > 0 {
		return time.Unix(claims.Exp, 0)
	}
	return time.Time{}
}
