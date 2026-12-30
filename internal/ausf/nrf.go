package ausf

import (
	"context"
	"net/url"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// apiFullVersion is the version of the Rel-17 OpenAPI file of
// Nausf_UEAuthentication in TS 29.509 V17.12.0; TS 29.510 wants the "Full
// version number of the API as specified in clause 4.3.1 of 3GPP TS 29.501".
const apiFullVersion = "1.2.3"

// StartNRFRegistration registers the AUSF with the NRF and starts the
// heartbeat. It blocks until the registration succeeds.
func (s *Server) StartNRFRegistration() {
	if s.cfg.NRFAddress == "" {
		s.log.Info("ausf: NRF address not configured, skipping registration")
		return
	}
	profile := s.nfProfile()
	s.log.Info("ausf: advertising SBI address to NRF", zap.Strings("ip", profile.IPv4Addresses), zap.Int("port", s.cfg.BindPort))
	s.nrf.Start(sbi.NewNRFRegistrar("ausf", s.cfg.NRFAddress, s.cfg.NFInstanceID, profile, s.log, s.pt, s.cfg.SBIClient))
}

func (s *Server) nfProfile() sbi.NFProfile {
	ip := sbi.ResolveAdvertiseIP(s.cfg.AdvertiseAddress, s.cfg.BindAddress, s.cfg.NRFAddress)
	if u, err := url.Parse(s.advertised); err == nil && u.Hostname() != "" {
		ip = u.Hostname() // the same as in the URIs given to the AMF
	}
	svc := sbi.MakeService("nausf-auth", sbi.SchemeFromTLS(s.cfg.TLSCertFile), ip, s.cfg.BindPort, []string{"v1"})
	svc.Versions[0].APIFullVersion = apiFullVersion
	// TS 29.510: apiPrefix is an optional path in front of the API name. There
	// is none; the UDM and PCF send the service name there (DEV-005).
	svc.APIPrefix = ""
	return sbi.NFProfile{
		NFInstanceID:   s.cfg.NFInstanceID,
		NFInstanceName: "vectorcore-ausf",
		NFType:         "AUSF",
		NFStatus:       "REGISTERED",
		HeartBeatTimer: sbi.HeartbeatTimer,
		Priority:       s.cfg.Priority,
		Capacity:       s.cfg.Capacity,
		PLMNList:       sbi.PLMNListFromConfig(s.cfg.MCC, s.cfg.MNC),
		IPv4Addresses:  []string{ip},
		AllowedNFTypes: []string{"AMF"},
		NFServices:     []sbi.NFService{svc},
	}
}

// Deregister removes the NF from the NRF, for the shutdown.
func (s *Server) Deregister(ctx context.Context) { s.nrf.Deregister(ctx) }
