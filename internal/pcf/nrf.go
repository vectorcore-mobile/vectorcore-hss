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
		NFServices:     services,
	}

	registrar := sbi.NewNRFRegistrar("pcf", s.cfg.NRFAddress, s.cfg.NFInstanceID, profile, s.log, s.Peers(), s.sbiClient)
	s.nrf.Start(registrar)
}

// Deregister removes the NF from the NRF, for the shutdown, and ends the
// retries of SM policy updates and N5 terminations.
func (s *Server) Deregister(ctx context.Context) {
	s.stopOnce.Do(func() { close(s.stopped) })
	s.nrf.Deregister(ctx)
}
