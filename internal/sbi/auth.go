package sbi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"
)

// TokenCheck checks the OAuth2 access tokens of requests to one of our NFs, as
// NF service producer.
type TokenCheck struct {
	required   bool // a request without a token is refused
	keys       []crypto.PublicKey
	instanceID string
	nfTypes    []string
}

// NewTokenCheck returns the check for the NF with this instance ID and these
// NF types. TS 29.500 §6.7.3: "An NF service producer shall decide to accept or
// reject an API request without the OAuth2.0 access token [...] based on local
// configuration": rejected if enabled and not bypassed. But "if an NF service
// receives an OAuth 2.0 access token [...], the NF service shall validate the
// access token [...] before allowing access", so a token that is there is
// checked in any case.
//
// The signature is verified "using NRF's public key" (TS 33.501 §13.4.1.1.2
// step 2), which "the NRF and NF Service Producer share" beforehand: 3GPP has
// no request for it, so it comes from keyFile. Without a keyFile no token can
// be checked, and a request with one is refused.
func NewTokenCheck(enabled, bypass bool, keyFile, instanceID string, log *zap.Logger, nfTypes ...string) (*TokenCheck, error) {
	c := &TokenCheck{required: enabled && !bypass, instanceID: instanceID, nfTypes: nfTypes}
	if keyFile == "" {
		if c.required {
			log.Error("sbi: oauth2_enabled is set without nrf_public_key_file: all requests are refused", zap.Strings("nf_type", nfTypes))
		}
		return c, nil
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("nrf_public_key_file: %w", err)
	}
	if c.keys, err = parsePublicKeys(raw); err != nil {
		return nil, fmt.Errorf("nrf_public_key_file %s: %w", keyFile, err)
	}
	return c, nil
}

// parsePublicKeys reads PEM public keys and certificates. More than one lets
// the NRF change its key.
func parsePublicKeys(raw []byte) ([]crypto.PublicKey, error) {
	var keys []crypto.PublicKey
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		var key any
		var err error
		switch block.Type {
		case "PUBLIC KEY":
			key, err = x509.ParsePKIXPublicKey(block.Bytes)
		case "RSA PUBLIC KEY":
			key, err = x509.ParsePKCS1PublicKey(block.Bytes)
		case "CERTIFICATE":
			var cert *x509.Certificate
			if cert, err = x509.ParseCertificate(block.Bytes); err == nil {
				key = cert.PublicKey
			}
		default:
			return nil, fmt.Errorf("%q is not a public key or certificate", block.Type)
		}
		if err != nil {
			return nil, err
		}
		switch key.(type) {
		case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
			keys = append(keys, key)
		default:
			return nil, fmt.Errorf("unsupported key type %T", key)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("no PEM public key or certificate")
	}
	return keys, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
}

// jwtClaims is what is checked of TS 29.510 table 6.3.5.2.4-1. The claims on
// PLMN, slice and NF set are ignored: "If an NF service producer that receives
// this IE [...] does not understand this IE, it shall be ignored."
type jwtClaims struct {
	Aud   audience `json:"aud"`
	Scope string   `json:"scope"`
	Exp   *int64   `json:"exp"`
	Nbf   *int64   `json:"nbf"`
}

// audience is an NF type, or an array of NF instance IDs (§6.3.5.4.1).
type audience []string

func (a *audience) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*a = audience{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(a))
}

var errScope = errors.New("jwt: required scope is not in the token")

// Require lets a request through to next if its access token is valid for the
// service named scope, or if it has none and none is required.
func (c *TokenCheck) Require(scope string, log *zap.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" && !c.required {
			next.ServeHTTP(w, r)
			return
		}
		fields := append(RequestMetaFromContext(r.Context()).LogFields(),
			zap.String("path", r.URL.Path), zap.String("required_scope", scope))

		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		token = strings.TrimSpace(token)
		if !strings.EqualFold(scheme, "Bearer") || token == "" {
			log.Warn("sbi: missing bearer token", fields...)
			refuse(w, r, http.StatusUnauthorized, "", "no access token")
			return
		}
		if len(c.keys) == 0 {
			log.Warn("sbi: no NRF public key configured, rejecting request", fields...)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"status":503,"detail":"access tokens cannot be checked"}`)
			return
		}
		err := c.validate(token, scope, time.Now())
		switch {
		case err == nil:
			next.ServeHTTP(w, r)
		case errors.Is(err, errScope):
			log.Warn("sbi: access token without the required scope", fields...)
			refuse(w, r, http.StatusForbidden, fmt.Sprintf(`, error="insufficient_scope", scope=%q`, scope), "insufficient scope")
		default:
			log.Warn("sbi: invalid access token", append(fields, zap.Error(err))...)
			refuse(w, r, http.StatusUnauthorized, `, error="invalid_token"`, "invalid access token")
		}
	})
}

// refuse answers as TS 29.500 §6.7.3: 401 or 403 "together with the
// "WWW-Authenticate" header", scheme Bearer, realm "the URI of the service
// (i.e. API URI)", and an error only "if the request contained a token".
func refuse(w http.ResponseWriter, r *http.Request, status int, params, detail string) {
	root := "http://"
	if r.TLS != nil {
		root = "https://"
	}
	api := r.URL.Path // {apiName}/{apiVersion}/...
	if p := strings.SplitN(api, "/", 4); len(p) == 4 {
		api = "/" + p[1] + "/" + p[2]
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer realm=%q", root+r.Host+api)+params)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"status":%d,"detail":%q}`, status, detail)
}

// validate is TS 33.501 §13.4.1.1.2 step 2: signature, audience, scope and
// expiry.
func (c *TokenCheck) validate(token, scope string, now time.Time) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("jwt: expected three parts")
	}
	var header jwtHeader
	if err := decodeJWTPart(parts[0], &header); err != nil {
		return fmt.Errorf("jwt: header: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("jwt: signature: %w", err)
	}
	err = errors.New("jwt: no key")
	for _, key := range c.keys {
		if err = verifyJWTSignature(header.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err == nil {
			break
		}
	}
	if err != nil {
		return err
	}

	var claims jwtClaims
	if err := decodeJWTPart(parts[1], &claims); err != nil {
		return fmt.Errorf("jwt: claims: %w", err)
	}
	if claims.Exp == nil || now.Unix() >= *claims.Exp {
		return errors.New("jwt: token expired")
	}
	if claims.Nbf != nil && now.Unix() < *claims.Nbf {
		return errors.New("jwt: token not yet valid")
	}
	// "It checks that the audience claim in the access token matches its own
	// identity or the type of NF Service Producer."
	if !slices.ContainsFunc(claims.Aud, func(a string) bool {
		return strings.EqualFold(a, c.instanceID) || slices.Contains(c.nfTypes, a)
	}) {
		return errors.New("jwt: token is for another NF")
	}
	if !slices.Contains(strings.Fields(claims.Scope), scope) {
		return errScope
	}
	return nil
}

func decodeJWTPart(part string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

func verifyJWTSignature(alg string, key crypto.PublicKey, signingInput, signature []byte) error {
	switch alg {
	case "RS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for RS256")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], signature)
	case "RS384":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for RS384")
		}
		sum := sha512.Sum384(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA384, sum[:], signature)
	case "RS512":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for RS512")
		}
		sum := sha512.Sum512(signingInput)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA512, sum[:], signature)
	case "PS256":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for PS256")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPSS(pub, crypto.SHA256, sum[:], signature, nil)
	case "PS384":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for PS384")
		}
		sum := sha512.Sum384(signingInput)
		return rsa.VerifyPSS(pub, crypto.SHA384, sum[:], signature, nil)
	case "PS512":
		pub, ok := key.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for PS512")
		}
		sum := sha512.Sum512(signingInput)
		return rsa.VerifyPSS(pub, crypto.SHA512, sum[:], signature, nil)
	case "ES256":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for ES256")
		}
		sum := sha256.Sum256(signingInput)
		return verifyECDSA(pub, sum[:], signature)
	case "ES384":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for ES384")
		}
		sum := sha512.Sum384(signingInput)
		return verifyECDSA(pub, sum[:], signature)
	case "ES512":
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for ES512")
		}
		sum := sha512.Sum512(signingInput)
		return verifyECDSA(pub, sum[:], signature)
	case "EdDSA":
		pub, ok := key.(ed25519.PublicKey)
		if !ok {
			return errors.New("jwt: key type mismatch for EdDSA")
		}
		if !ed25519.Verify(pub, signingInput, signature) {
			return errors.New("jwt: invalid EdDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("jwt: unsupported alg %q", alg)
	}
}

func verifyECDSA(pub *ecdsa.PublicKey, digest, signature []byte) error {
	size := (pub.Curve.Params().BitSize + 7) / 8
	if len(signature) != size*2 {
		return errors.New("jwt: invalid ECDSA signature length")
	}
	r := new(big.Int).SetBytes(signature[:size])
	s := new(big.Int).SetBytes(signature[size:])
	if !ecdsa.Verify(pub, digest, r, s) {
		return errors.New("jwt: invalid ECDSA signature")
	}
	return nil
}
