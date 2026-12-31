package udm

// server.go — VectorCore UDR/UDM server.
//
// Implements the 3GPP Nudm SBI interfaces used by Open5GS AUSF, AMF, and SMF.
// VectorCore acts as both UDM (application logic) and UDR (data repository) —
// there is no separate UDR process; we go directly to PostgreSQL.
//
// Interfaces served:
//   nudm-ueau  — Nudm_UEAuthentication  (AUSF calls this for 5G-AKA vectors)
//   nudm-sdm   — Nudm_SDM              (AMF/SMF fetch subscription data)
//   nudm-uecm  — Nudm_UECM             (AMF/SMF register UE context)
//
// Transport: HTTP/2.  TLS absent → h2c (cleartext HTTP/2, typical for labs).
//            TLS present → TLS + h2 (production).

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
	"github.com/svinson1121/vectorcore-hss/internal/taccache"
)

// Server is the UDR/UDM HTTP/2 server.
type Server struct {
	cfg    config.UDMConfig
	store  repository.Repository
	log    *zap.Logger
	tokens *sbi.TokenCheck
	hnet   *HNetKeyStore
	pt     *peertracker.Tracker
	fpt    *peertracker.Tracker
	tac    *taccache.Cache
	pub    geored.TypedPublisher

	eirNoMatchResp int
	eirIMSIIMEILog bool

	// The UDR is served here too, as an NF of its own.
	udrInstanceID string
	udrTokens     *sbi.TokenCheck

	sbiClient   *sbi.Client
	nrf, udrNRF sbi.Registration
}

// New creates a new UDM server.
// If cfg.NFInstanceID is empty a random UUID v4 is generated so the NRF
// registration always has a stable-per-process identity.
func New(cfg config.UDMConfig, store repository.Repository, log *zap.Logger) *Server {
	if cfg.NFInstanceID == "" {
		cfg.NFInstanceID = sbi.NewNFInstanceID()
		log.Info("udm: generated NFInstanceID", zap.String("nf_instance_id", cfg.NFInstanceID))
	}

	hnet, err := LoadHNetKeys(cfg.SUCIDecryptionKeys)
	if err != nil {
		log.Fatal("udm: failed to load HNet keys", zap.Error(err))
	}
	if len(cfg.SUCIDecryptionKeys) > 0 {
		log.Info("udm: loaded SUCI decryption keys", zap.Int("count", len(cfg.SUCIDecryptionKeys)))
	}

	udrInstanceID := cfg.UDRNFInstanceID
	if udrInstanceID == "" {
		udrInstanceID = sbi.NewNFInstanceID()
		log.Info("udr: generated NFInstanceID", zap.String("nf_instance_id", udrInstanceID))
	}

	// The audience of a token is the NF type or instance of the UDM or the UDR.
	tokens, err := sbi.NewTokenCheck(cfg.OAuth2Enabled, cfg.OAuth2Bypass, cfg.NRFPublicKeyFile, cfg.NFInstanceID, log, "UDM")
	if err != nil {
		log.Fatal("udm: OAuth2 setup failed", zap.Error(err))
	}
	udrTokens, err := sbi.NewTokenCheck(cfg.OAuth2Enabled, cfg.OAuth2Bypass, cfg.NRFPublicKeyFile, udrInstanceID, log, "UDR")
	if err != nil {
		log.Fatal("udr: OAuth2 setup failed", zap.Error(err))
	}
	client, err := sbi.NewClient(cfg.SBIClient)
	if err != nil {
		log.Fatal("udm: SBI client setup failed", zap.Error(err))
	}
	return &Server{
		sbiClient:     client,
		udrInstanceID: udrInstanceID,
		udrTokens:     udrTokens,
		cfg:           cfg,
		store:         store,
		log:           log,
		tokens:        tokens,
		hnet:          hnet,
		pt:            peertracker.New(),
		fpt:           peertracker.NewWithMaxAge(2 * time.Minute),
		pub:           geored.NoopTypedPublisher{},
	}
}

func (s *Server) UsePeerTrackers(pt, fpt *peertracker.Tracker) {
	s.pt = pt
	s.fpt = fpt
}

func (s *Server) Config() config.UDMConfig {
	return s.cfg
}

func (s *Server) WithTAC(c *taccache.Cache) *Server {
	s.tac = c
	return s
}

// WithGeored attaches a GeoRed publisher to the UDM.
func (s *Server) WithGeored(pub geored.TypedPublisher) *Server {
	s.pub = pub
	return s
}

func (s *Server) WithEIR(noMatchResp int, imsiIMEILog bool) *Server {
	s.eirNoMatchResp = noMatchResp
	s.eirIMSIIMEILog = imsiIMEILog
	return s
}

func (s *Server) MountRoutes(r *chi.Mux) {
	s.mountRoutes(r)
}

func (s *Server) StartNRFRegistration() {
	s.startNRFRegistration()
}

// Peers returns the live SBI peer tracker.
func (s *Server) Peers() *peertracker.Tracker {
	if s.pt == nil {
		s.pt = peertracker.New()
	}
	return s.pt
}

func (s *Server) ForwardedPeers() *peertracker.Tracker {
	if s.fpt == nil {
		s.fpt = peertracker.NewWithMaxAge(2 * time.Minute)
	}
	return s.fpt
}

// Start begins listening.  Blocks until a fatal error.
func (s *Server) Start() error {
	r := chi.NewRouter()
	s.mountRoutes(r)

	addr := net.JoinHostPort(s.cfg.BindAddress, fmt.Sprintf("%d", s.cfg.BindPort))
	s.log.Info("udm: UDR/UDM listening", zap.String("addr", addr))

	// Before the registration: with a bad file we do not start.
	var tlsConfig *tls.Config
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		var err error
		if tlsConfig, err = sbi.ServerTLS(s.cfg.TLSCertFile, s.cfg.TLSKeyFile, s.cfg.TLSClientCAFile); err != nil {
			return fmt.Errorf("udm: %w", err)
		}
	}

	// Start NRF registration in the background.
	go s.startNRFRegistration()

	if tlsConfig != nil {
		srv := &http.Server{
			Addr:      addr,
			Handler:   sbi.InboundMetadataMiddleware(s.ForwardedPeers(), "https/h2")(r),
			TLSConfig: tlsConfig,
			ConnState: s.connState("https/h2"),
		}
		http2.ConfigureServer(srv, nil)
		return srv.ListenAndServeTLS("", "")
	}

	// Cleartext HTTP/2 (h2c) — the normal mode for Open5GS lab deployments.
	srv := &http.Server{
		Addr:      addr,
		Handler:   h2c.NewHandler(sbi.InboundMetadataMiddleware(s.ForwardedPeers(), "h2c")(r), &http2.Server{}),
		ConnState: s.connState("h2c"),
	}
	return srv.ListenAndServe()
}

func (s *Server) connState(transport string) func(net.Conn, http.ConnState) {
	return func(conn net.Conn, state http.ConnState) {
		remote := conn.RemoteAddr().String()
		switch state {
		case http.StateNew, http.StateActive, http.StateIdle:
			s.Peers().Add(peertracker.Peer{
				Name:       sbi.PeerDisplayName(remote, s.cfg.SBIClient.SCPAddress),
				RemoteAddr: remote,
				Transport:  transport,
			})
		case http.StateHijacked, http.StateClosed:
			s.Peers().Remove(remote)
		}
	}
}

// mountRoutes registers all Nudm endpoints on the chi router.
// Both v1 and v2 URL prefixes are mounted to the same handlers.
func (s *Server) mountRoutes(r *chi.Mux) {
	// The methods are those in the OpenAPI files of TS 29.503 and TS 29.504.
	all := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	for _, ver := range []string{"/v1", "/v2"} {
		// nudm-ueau — UE authentication (AUSF)
		sbi.MountAPI(r, s.log, "/nudm-ueau"+ver, "", []string{"GET", "POST", "PUT"}, func(r chi.Router) {
			const scope = "nudm-ueau"
			r.Post("/{supi}/security-information/generate-auth-data", s.wrapOAuth(scope, s.handleGenerateAuthData))
			r.Post("/{supi}/auth-events", s.wrapOAuth(scope, s.handleAuthEvent))
			r.Put("/{supi}/auth-events/{authEventId}", s.wrapOAuth(scope, s.handleAuthEventRemoval))
		})

		// nudm-sdm — Subscription data management (AMF, SMF)
		sbi.MountAPI(r, s.log, "/nudm-sdm"+ver, "", all, func(r chi.Router) {
			const scope = "nudm-sdm"
			r.Get("/{supi}", s.wrapOAuth(scope, s.handleGetDataSets))
			r.Get("/{supi}/am-data", s.wrapOAuth(scope, s.handleAMData))
			r.Get("/{supi}/sm-data", s.wrapOAuth(scope, s.handleSMData))
			r.Get("/{supi}/smf-select-data", s.wrapOAuth(scope, s.handleSMFSelectData))
			r.Get("/{supi}/nssai", s.wrapOAuth(scope, s.handleNSSAI))
			r.Get("/{supi}/ue-context-in-smf-data", s.wrapOAuth(scope, s.handleUEContextInSMFData))
			r.Post("/{supi}/sdm-subscriptions", s.wrapOAuth(scope, s.handleSDMSubscribe))
			r.Delete("/{supi}/sdm-subscriptions/{subscriptionId}", s.wrapOAuth(scope, s.handleSDMUnsubscribe))
		})

		// nudr-dr — UDR Data Management (N36: PCF → UDR, N37: NEF → UDR)
		sbi.MountAPI(r, s.log, "/nudr-dr"+ver, "policy-data/ues/", all, func(r chi.Router) {
			const scope = "nudr-dr"
			r.Get("/policy-data/ues/{ueId}/am-data", s.wrapOAuth(scope, s.handleUDRAMPolicyData))
			r.Get("/policy-data/ues/{ueId}/sm-data", s.wrapOAuth(scope, s.handleUDRSMPolicyData))
			r.Get("/policy-data/ues/{ueId}/ue-policy-set", s.wrapOAuth(scope, s.handleUDRUEPolicySet))
			r.Get("/policy-data/sms-management-data/{ueId}", s.wrapOAuth(scope, s.handleUDRSMSManagement))
		})
	}

	// nudm-uecm — UE context management (AMF, SMF) — v1 only in Open5GS
	sbi.MountAPI(r, s.log, "/nudm-uecm/v1", "", all, func(r chi.Router) {
		const scope = "nudm-uecm"
		const amf = "/{supi}/registrations/amf-3gpp-access"
		const smf = "/{supi}/registrations/smf-registrations/{pduSessionId}"
		r.Put(amf, s.wrapOAuth(scope, s.handleAMFRegistrationPut))
		// DEVIATION(DEV-026): the PATCH may be application/json, as the Open5GS AMF sends it.
		r.Patch(amf, s.tokens.Require(scope, s.log, sbi.CheckBody(s.handleAMFRegistrationPatch, "application/json")).ServeHTTP)
		r.Delete(amf, s.wrapOAuth(scope, s.handleAMFRegistrationDelete))
		r.Get("/{supi}/registrations", s.wrapOAuth(scope, s.handleGetRegistrations))
		r.Put(smf, s.wrapOAuth(scope, s.handleSMFRegistrationPut))
		r.Delete(smf, s.wrapOAuth(scope, s.handleSMFRegistrationDelete))
	})

	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok","nf":"UDM/UDR"}`))
	})
}

// wrapOAuth wraps a handler with OAuth2 middleware for the given scope, and the
// check of the body format.
func (s *Server) wrapOAuth(scope string, h http.HandlerFunc) http.HandlerFunc {
	if scope == "nudr-dr" {
		return s.udrTokens.Require(scope, s.log, sbi.CheckBody(h)).ServeHTTP
	}
	return s.tokens.Require(scope, s.log, sbi.CheckBody(h)).ServeHTTP
}

// ── JSON helpers ─────────────────────────────────────────────────────────────

func jsonOK(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(v)
}

// problemDetails is the TS 29.571 ProblemDetails error body.
type problemDetails struct {
	Title         string         `json:"title,omitempty"`
	Status        int            `json:"status"`
	Detail        string         `json:"detail,omitempty"`
	Cause         string         `json:"cause,omitempty"`
	InvalidParams []invalidParam `json:"invalidParams,omitempty"`
}

// invalidParam is the TS 29.571 InvalidParam. Param is a JSON Pointer for a
// member of the body, "query: " and the name for a query parameter, or the name
// in braces for a variable part of the path (table 5.2.4.6-1).
type invalidParam struct {
	Param  string `json:"param"`
	Reason string `json:"reason,omitempty"`
}

// Causes of TS 29.500 table 5.2.7.2-1, TS 29.503 tables 6.1.7.3-1, 6.2.7.3-1
// and 6.3.7.3-1, and TS 29.504 table 6.1.6-2.
const (
	causeInvalidMsgFormat     = "INVALID_MSG_FORMAT"
	causeMandatoryIEIncorrect = "MANDATORY_IE_INCORRECT"
	causeMandatoryIEMissing   = "MANDATORY_IE_MISSING"
	causeOptionalIEIncorrect  = "OPTIONAL_IE_INCORRECT"
	causeSystemFailure        = "SYSTEM_FAILURE"
	causeUserNotFound         = "USER_NOT_FOUND"
)

// problemJSON writes an application/problem+json error.
func problemJSON(w http.ResponseWriter, code int, cause, detail string, params ...invalidParam) {
	w.Header().Set("Content-Type", "application/problem+json")
	if code == http.StatusNotImplemented {
		// TS 29.503 table 6.3.3.2.4.2.2-2: "This response shall not be cached."
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(problemDetails{
		Title:         http.StatusText(code),
		Status:        code,
		Detail:        detail,
		Cause:         cause,
		InvalidParams: params,
	})
}

// badParam is a 400 for one parameter. TS 29.500 table 5.2.7.2-1 NOTE 1:
// invalidParams "shall be included [...] indicating unsupported, missing or
// incorrect IE(s) or query parameter(s)".
func badParam(w http.ResponseWriter, cause, param, reason string) {
	problemJSON(w, http.StatusBadRequest, cause, reason, invalidParam{Param: param, Reason: reason})
}

func badBody(w http.ResponseWriter) {
	problemJSON(w, http.StatusBadRequest, causeInvalidMsgFormat, "body is not valid JSON of the expected type")
}

func userNotFound(w http.ResponseWriter) {
	problemJSON(w, http.StatusNotFound, causeUserNotFound, "")
}

func systemFailure(w http.ResponseWriter) {
	problemJSON(w, http.StatusInternalServerError, causeSystemFailure, "")
}

// identityError answers a request whose UE identity, the path variable param,
// was not accepted by ParseSUPIWithKeys.
func identityError(w http.ResponseWriter, param string, err error) {
	switch {
	case errors.Is(err, errNotIMSI):
		userNotFound(w)
	// TS 29.503 table 6.3.7.3-1.
	case errors.Is(err, errUnsupportedScheme):
		problemJSON(w, http.StatusNotImplemented, "UNSUPPORTED_PROTECTION_SCHEME", "")
	case errors.Is(err, errUnknownHNKey):
		problemJSON(w, http.StatusForbidden, "INVALID_HN_PUBLIC_KEY_IDENTIFIER", "")
	case errors.Is(err, errSchemeOutput):
		problemJSON(w, http.StatusForbidden, "INVALID_SCHEME_OUTPUT", "")
	default:
		badParam(w, causeMandatoryIEIncorrect, param, "not a valid UE identity")
	}
}
