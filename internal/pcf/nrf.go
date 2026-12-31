package pcf

import (
	"context"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

func (s *Server) startNRFRegistration() {
	if s.cfg.NRFAddress == "" {
		s.log.Info("pcf: NRF address not configured, skipping registration")
		return
	}

	scheme := sbi.SchemeFromTLS(s.cfg.TLSCertFile)
	ourIP := sbi.ResolveAdvertiseIP(s.cfg.AdvertiseAddress, s.cfg.BindAddress, s.cfg.NRFAddress)
	s.log.Info("pcf: advertising SBI address to NRF", zap.String("ip", ourIP), zap.Int("port", s.cfg.BindPort))
	services := []sbi.NFService{
		sbi.MakeService("npcf-smpolicycontrol", scheme, ourIP, s.cfg.BindPort, []string{"v1"}),
		sbi.MakeService("npcf-am-policy-control", scheme, ourIP, s.cfg.BindPort, []string{"v1"}),
		// N5: the P-CSCF reaches us through the SCP by this service name.
		sbi.MakeService("npcf-policyauthorization", scheme, ourIP, s.cfg.BindPort, []string{"v1"}),
	}

	profile := sbi.NFProfile{
		NFInstanceID:   s.cfg.NFInstanceID,
		NFInstanceName: "vectorcore-pcf",
		NFType:         "PCF",
		NFStatus:       "REGISTERED",
		Priority:       s.cfg.Priority,
		Capacity:       s.cfg.Capacity,
		PLMNList:       sbi.PLMNListFromConfig(s.cfg.MCC, s.cfg.MNC),
		FQDN:           sbi.AdvertisedFQDN(s.cfg.TLSCertFile, s.cfg.FQDN),
		IPv4Addresses:  []string{ourIP},
		AllowedNFTypes: allowedNFTypes,
		NFServices:     services,
	}

	registrar := sbi.NewNRFRegistrar("pcf", s.cfg.NRFAddress, s.cfg.NFInstanceID, profile, s.log, s.Peers(), s.sbiClient)
	s.nrf.Start(registrar)
}

// allowedNFTypes is the NF profile's allowedNfTypes, TS 29.510 table
// 6.1.6.2.2-1: "Type of the NFs allowed to access the NF instance". PCSCF
// (NFType, table 6.1.6.3.3-1): "The P-CSCF acting as a NF service consumer"
// of Npcf_PolicyAuthorization (TS 29.514 §4.2.2.27).
var allowedNFTypes = []string{"AMF", "SMF", "AF", "PCSCF", "UDM", "NRF"}

// Deregister removes the NF from the NRF, for the shutdown.
func (s *Server) Deregister(ctx context.Context) { s.nrf.Deregister(ctx) }
