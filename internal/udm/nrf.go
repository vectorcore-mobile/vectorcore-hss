package udm

// nrf.go — NRF client: registration and heartbeat.

import (
	"context"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// startNRFRegistration registers the UDM with the NRF and starts the heartbeat.
// Runs in a separate goroutine; retries with backoff if the NRF is unreachable.
func (s *Server) startNRFRegistration() {
	if s.cfg.NRFAddress == "" {
		s.log.Info("udm: NRF address not configured, skipping registration")
		return
	}

	scheme := sbi.SchemeFromTLS(s.cfg.TLSCertFile)
	ourIP := sbi.ResolveAdvertiseIP(s.cfg.AdvertiseAddress, s.cfg.BindAddress, s.cfg.NRFAddress)
	s.log.Info("udm: advertising SBI address to NRF", zap.String("ip", ourIP), zap.Int("port", s.cfg.BindPort))
	services := []sbi.NFService{
		sbi.MakeService("nudm-ueau", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"}),
		sbi.MakeService("nudm-sdm", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"}),
		sbi.MakeService("nudm-uecm", scheme, ourIP, s.cfg.BindPort, []string{"v1"}),
		sbi.MakeService("nudr-dr", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"}),
	}

	profile := sbi.NFProfile{
		NFInstanceID:   s.cfg.NFInstanceID,
		NFInstanceName: "vectorcore-udm-udr",
		NFType:         "UDM",
		NFStatus:       "REGISTERED",
		Priority:       s.cfg.Priority,
		Capacity:       s.cfg.Capacity,
		PLMNList:       sbi.PLMNListFromConfig(s.cfg.MCC, s.cfg.MNC),
		IPv4Addresses:  []string{ourIP},
		AllowedNFTypes: []string{"AUSF", "AMF", "SMF", "PCF", "NEF"},
		NFServices:     services,
	}

	registrar := sbi.NewNRFRegistrar("udm", s.cfg.NRFAddress, s.cfg.NFInstanceID, profile, s.log, s.Peers(), s.cfg.SBIClient)
	s.nrf.Start(registrar)
}

// Deregister removes the NF from the NRF, for the shutdown.
func (s *Server) Deregister(ctx context.Context) { s.nrf.Deregister(ctx) }
