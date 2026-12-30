// Package ausf is the 5G Authentication Server Function: 5G AKA over N12
// (Nausf_UEAuthentication, TS 29.509) with the UDM behind N13 (TS 29.503).
//
// It never sees Ki or OPc, does not decrypt the SUCI and has no access to the
// database. Vectors and keys are kept in memory only and must never be logged.
package ausf

import (
	"context"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

const basePath = "/nausf-auth/v1"

// Server is the AUSF. It has no listener of its own: package fivegc serves
// its routes.
type Server struct {
	cfg     config.AUSFConfig
	log     *zap.Logger
	tokens  *sbi.TokenCheck
	pt      *peertracker.Tracker
	store   *contextStore
	udm     udmClient
	allowed map[string]bool // serving PLMNs, as MCC + 3-digit MNC
	// advertised is scheme://host:port of this node, for Location and href.
	// Empty when no address is configured or can be derived.
	advertised string
	now        func() time.Time

	nrf sbi.Registration
}

func New(cfg config.AUSFConfig, log *zap.Logger) (*Server, error) {
	if cfg.NFInstanceID == "" {
		cfg.NFInstanceID = sbi.NewNFInstanceID()
		log.Info("ausf: generated NFInstanceID", zap.String("nf_instance_id", cfg.NFInstanceID))
	}
	allowed, err := allowedPLMNs(cfg)
	if err != nil {
		return nil, err
	}
	udmRoot, err := udmAPIRoot(cfg)
	if err != nil {
		return nil, err
	}
	tokens, err := sbi.NewTokenCheck(cfg.OAuth2Enabled, cfg.OAuth2Bypass, cfg.NRFPublicKeyFile, cfg.NFInstanceID, log, "AUSF")
	if err != nil {
		return nil, fmt.Errorf("ausf: %w", err)
	}
	return &Server{
		cfg:        cfg,
		log:        log,
		tokens:     tokens,
		pt:         peertracker.New(),
		store:      newContextStore(cfg.AuthContextTTL, cfg.MaxAuthContexts),
		udm:        &sbiUDMClient{client: sbi.NewClient(cfg.SBIClient), apiRoot: udmRoot, instanceID: cfg.NFInstanceID},
		allowed:    allowed,
		advertised: advertisedRoot(cfg),
		now:        time.Now,
	}, nil
}

// allowedPLMNs returns the serving PLMNs that may be used: the configured
// ones, or the home PLMN. The serving network name always has a 3-digit MNC.
func allowedPLMNs(cfg config.AUSFConfig) (map[string]bool, error) {
	plmns := cfg.AllowedServingPLMNs
	if len(plmns) == 0 {
		plmns = []string{cfg.MCC + cfg.MNC}
	}
	out := make(map[string]bool, len(plmns))
	for _, p := range plmns {
		if len(p) != 5 && len(p) != 6 {
			return nil, fmt.Errorf("ausf: no serving network can be authorized: set hss.MCC and hss.MNC, or 5gc.ausf.allowed_serving_plmns")
		}
		out[plmnKey(p[:3], p[3:])] = true
	}
	return out, nil
}

func plmnKey(mcc, mnc string) string {
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return mcc + mnc
}

// advertisedRoot returns the root of the URIs given to the AMF. They must be
// this node's own: the context is only here, and r.Host may be the SCP's.
func advertisedRoot(cfg config.AUSFConfig) string {
	ip := sbi.ResolveAdvertiseIP(cfg.AdvertiseAddress, cfg.BindAddress, cfg.NRFAddress)
	if isLoopbackHost(ip) && !isLoopbackHost(cfg.BindAddress) && !isLoopbackHost(cfg.AdvertiseAddress) {
		// ResolveAdvertiseIP found no address (or the NRF is on this host).
		return "" // see Server.root
	}
	return sbi.SchemeFromTLS(cfg.TLSCertFile) + "://" + net.JoinHostPort(ip, strconv.Itoa(cfg.BindPort))
}

// root returns the advertised root, else the local address the request came in on.
func (s *Server) root(r *http.Request) string {
	if s.advertised != "" {
		return s.advertised
	}
	host := r.Host
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		host = a.String()
	}
	return sbi.SchemeFromTLS(s.cfg.TLSCertFile) + "://" + host
}

// udmAPIRoot returns the configured UDM, or the one in this process.
func udmAPIRoot(cfg config.AUSFConfig) (string, error) {
	if cfg.UDMAddress != "" {
		return cfg.UDMAddress, nil
	}
	port := strconv.Itoa(cfg.BindPort)
	if cfg.SBIClient.Mode != sbi.RoutingModeSCP {
		host := cfg.BindAddress
		if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
			host = "127.0.0.1"
		}
		return "http://" + net.JoinHostPort(host, port), nil
	}
	// The SCP makes the connection, so it needs an address it can reach.
	toward := cfg.NRFAddress
	if toward == "" {
		toward = cfg.SBIClient.SCPAddress
	}
	ip := sbi.ResolveAdvertiseIP(cfg.AdvertiseAddress, cfg.BindAddress, toward)
	scp, err := url.Parse(cfg.SBIClient.SCPAddress)
	if err != nil || isLoopbackHost(ip) && !isLoopbackHost(scp.Hostname()) {
		return "", fmt.Errorf("ausf: the SCP cannot reach the UDM on a loopback address: set 5gc.sbi.advertise_address or 5gc.ausf.udm_address")
	}
	return "http://" + net.JoinHostPort(ip, port), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// UsePeerTrackers takes the trackers of the shared listener.
func (s *Server) UsePeerTrackers(pt, _ *peertracker.Tracker) { s.pt = pt }

// MountRoutes adds the Nausf_UEAuthentication routes (TS 29.509 §6.1.3).
// Only 5G AKA is there: no eap-session, rg- or
// prose-authentications.
func (s *Server) MountRoutes(r *chi.Mux) {
	const confirmation = "/ue-authentications/{authCtxId}/5g-aka-confirmation"
	api := chi.NewRouter()
	api.Use(checkMethod)
	api.NotFound(notFound)
	api.Post("/ue-authentications", s.wrapOAuth(jsonBody(s.handleAuthenticate)))
	api.Post("/ue-authentications/deregister", s.wrapOAuth(jsonBody(s.handleDeregister)))
	api.Put(confirmation, s.wrapOAuth(jsonBody(s.handleConfirm)))
	api.Delete(confirmation, s.wrapOAuth(s.handleRemove))
	r.Mount(basePath, api)
}

// checkMethod: "A request using an HTTP method which is not supported by any
// resource of a given 5GC SBI API shall be rejected with the HTTP status code
// "501 Not Implemented"" (TS 29.500 §5.2.7.2). A method that only another
// resource has gets 405 with Allow from the router.
func checkMethod(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodDelete:
			next.ServeHTTP(w, r)
		default:
			writeProblem(w, newProblem(http.StatusNotImplemented, "", "no resource of this API has the method"))
		}
	})
}

// jsonBody: "If the received HTTP request contains unsupported payload format,
// the NF shall reject the HTTP request with the HTTP status code "415
// Unsupported Media Type"" (TS 29.500 §5.2.7.2). Without a Content-Type the
// body itself decides (NOTE 3).
func jsonBody(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			// §6.9.2.1: with "an "Accept-Encoding" header in the response
			// indicating the supported encodings".
			w.Header().Set("Accept-Encoding", "identity")
			writeProblem(w, newProblem(http.StatusUnsupportedMediaType, "", "Content-Encoding is not supported"))
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != "application/json" {
				writeProblem(w, newProblem(http.StatusUnsupportedMediaType, "", "Content-Type is not application/json"))
				return
			}
		}
		next(w, r)
	}
}

// notFound is the 404 for a URI that is not in the API. TS 29.500 table
// 5.2.7.2-1: RESOURCE_URI_STRUCTURE_NOT_FOUND if "a fixed part after the first
// variable part" is unknown; before it (NOTE 5) there is no cause.
func notFound(w http.ResponseWriter, r *http.Request) {
	cause := ""
	if rest, ok := strings.CutPrefix(r.URL.Path, basePath+"/ue-authentications/"); ok && strings.Contains(rest, "/") {
		cause = "RESOURCE_URI_STRUCTURE_NOT_FOUND"
	}
	writeProblem(w, newProblem(http.StatusNotFound, cause, "no such resource"))
}

// wrapOAuth uses the only scope of the service (TS 29.509 §6.1.8).
func (s *Server) wrapOAuth(h http.HandlerFunc) http.HandlerFunc {
	return s.tokens.Require("nausf-auth", s.log, h).ServeHTTP
}

// detached keeps a request to the UDM going when the AMF closes its own: the
// result of an authentication must reach the UDM. It has its own time limit.
func detached(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }
