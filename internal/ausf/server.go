// Package ausf is the 5G Authentication Server Function: 5G AKA over N12
// (Nausf_UEAuthentication, TS 29.509) with the UDM behind N13 (TS 29.503).
//
// It never sees Ki or OPc, does not decrypt the SUCI and has no access to the
// database. Vectors and keys are kept in memory only and must never be logged.
package ausf

import (
	"context"
	"fmt"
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
	client  *sbi.Client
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
	client, err := sbi.NewClient(cfg.SBIClient)
	if err != nil {
		return nil, fmt.Errorf("ausf: %w", err)
	}
	udm := &sbiUDMClient{client: client, instanceID: cfg.NFInstanceID, log: log}
	if cfg.DiscoverUDM {
		udm.discovery = sbi.NewDiscovery(client, cfg.NRFAddress, "AUSF", cfg.NFInstanceID, "UDM", "nudm-ueau")
	} else if udm.apiRoot, err = udmAPIRoot(cfg); err != nil {
		return nil, err
	}
	tokens, err := sbi.NewTokenCheck(cfg.OAuth2Enabled, cfg.OAuth2Bypass, cfg.NRFPublicKeyFile, cfg.NFInstanceID, log, "AUSF")
	if err != nil {
		return nil, fmt.Errorf("ausf: %w", err)
	}
	if cfg.OAuth2Enabled && !cfg.OAuth2Bypass {
		// TS 29.500 §6.7.3: "an NF service consumer may use OAuth 2.0 for the
		// authorization of the API access, based on local configuration": the
		// setting that makes our own NFs want a token.
		udm.tokens = sbi.NewTokenClient(client, cfg.NRFAddress, "AUSF", cfg.NFInstanceID)
	}
	return &Server{
		cfg:        cfg,
		log:        log,
		tokens:     tokens,
		pt:         peertracker.New(),
		store:      newContextStore(cfg.AuthContextTTL, cfg.MaxAuthContexts),
		udm:        udm,
		client:     client,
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
	if name := sbi.AdvertisedFQDN(cfg.TLSCertFile, cfg.FQDN); name != "" {
		// TS 33.310 §6.1.3c.3: a server certificate "shall not contain only IP
		// address" and has the FQDN, so the AMF needs the name in the URI.
		return "https://" + net.JoinHostPort(name, strconv.Itoa(cfg.BindPort))
	}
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
// There are no rg- or prose-authentications.
func (s *Server) MountRoutes(r *chi.Mux) {
	const (
		confirmation = "/ue-authentications/{authCtxId}/5g-aka-confirmation"
		eapSession   = "/ue-authentications/{authCtxId}/eap-session"
	)
	sbi.MountAPI(r, s.log, basePath, "ue-authentications/", []string{"POST", "PUT", "DELETE"}, func(r chi.Router) {
		r.Post("/ue-authentications", s.wrapOAuth(s.handleAuthenticate))
		r.Post("/ue-authentications/deregister", s.wrapOAuth(s.handleDeregister))
		r.Put(confirmation, s.wrapOAuth(s.handleConfirm))
		r.Delete(confirmation, s.wrapOAuth(s.handleRemove(authType5GAKA)))
		r.Post(eapSession, s.wrapOAuth(s.handleEAP))
		r.Delete(eapSession, s.wrapOAuth(s.handleRemove(authTypeEAPAKAPrime)))
	})
}

// wrapOAuth uses the only scope of the service (TS 29.509 §6.1.8).
func (s *Server) wrapOAuth(h http.HandlerFunc) http.HandlerFunc {
	return s.tokens.Require("nausf-auth", s.log, sbi.CheckBody(h)).ServeHTTP
}

// detached keeps a request to the UDM going when the AMF closes its own: the
// result of an authentication must reach the UDM. It has its own time limit.
func detached(r *http.Request) context.Context { return context.WithoutCancel(r.Context()) }
