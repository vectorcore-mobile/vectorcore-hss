package udm

// nrf.go — NRF client: registration and heartbeat.

import (
	"context"
	"sync"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// startNRFRegistration registers the UDM and the UDR with the NRF and starts
// the heartbeats. Runs in a separate goroutine; retries with backoff if the NRF is unreachable.
func (s *Server) startNRFRegistration() {
	if s.cfg.NRFAddress == "" {
		s.log.Info("udm: NRF address not configured, skipping registration")
		return
	}

	scheme := sbi.SchemeFromTLS(s.cfg.TLSCertFile)
	ourIP := sbi.ResolveAdvertiseIP(s.cfg.AdvertiseAddress, s.cfg.BindAddress, s.cfg.NRFAddress)
	s.log.Info("udm: advertising SBI address to NRF", zap.String("ip", ourIP), zap.Int("port", s.cfg.BindPort))
	for reg, r := range map[*sbi.Registration]*sbi.NRFRegistrar{
		&s.nrf:    s.registrar("udm", s.udmProfile(scheme, ourIP)),
		&s.udrNRF: s.registrar("udr", s.udrProfile(scheme, ourIP)),
	} {
		go reg.Start(r)
	}
}

func (s *Server) registrar(name string, p sbi.NFProfile) *sbi.NRFRegistrar {
	return sbi.NewNRFRegistrar(name, s.cfg.NRFAddress, p.NFInstanceID, p, s.log, s.Peers(), s.sbiClient)
}

func (s *Server) udmProfile(scheme, ourIP string) sbi.NFProfile {
	services := []sbi.NFService{
		sbi.MakeService("nudm-ueau", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"}),
		sbi.MakeService("nudm-sdm", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"}),
		sbi.MakeService("nudm-uecm", scheme, ourIP, s.cfg.BindPort, []string{"v1"}),
	}
	// It gives out authentication vectors. TS 23.502 table 5.2.3.1-1: the
	// consumer of UEAuthentication Get and ResultConfirmation is the AUSF. The
	// HSS (GetHssAv) and the BSF (GetGbaAv) of TS 29.503 §5.4.2.1 are not in
	// the list, because we do not have those operations.
	services[0].AllowedNFTypes = []string{"AUSF"}

	return sbi.NFProfile{
		NFInstanceID:   s.cfg.NFInstanceID,
		NFInstanceName: "vectorcore-udm",
		NFType:         "UDM",
		NFStatus:       "REGISTERED",
		Priority:       s.cfg.Priority,
		Capacity:       s.cfg.Capacity,
		PLMNList:       sbi.PLMNListFromConfig(s.cfg.MCC, s.cfg.MNC),
		FQDN:           sbi.AdvertisedFQDN(s.cfg.TLSCertFile, s.cfg.FQDN),
		IPv4Addresses:  []string{ourIP},
		AllowedNFTypes: []string{"AUSF", "AMF", "SMF", "PCF", "NEF"},
		NFServices:     services,
	}

}

// udrProfile is the UDR's own profile: it is another NF type, with its own NF
// Instance ID. TS 29.510 table 6.1.6.2.2-1 has one nfType per profile, and
// lists only the MB-SMF and MB-UPF as collocated NFs of another one.
func (s *Server) udrProfile(scheme, ourIP string) sbi.NFProfile {
	return sbi.NFProfile{
		NFInstanceID:   s.udrInstanceID,
		NFInstanceName: "vectorcore-udr",
		NFType:         "UDR",
		NFStatus:       "REGISTERED",
		Priority:       s.cfg.Priority,
		Capacity:       s.cfg.Capacity,
		PLMNList:       sbi.PLMNListFromConfig(s.cfg.MCC, s.cfg.MNC),
		FQDN:           sbi.AdvertisedFQDN(s.cfg.TLSCertFile, s.cfg.FQDN),
		IPv4Addresses:  []string{ourIP},
		// TS 29.504 §4: "The known NF Service Consumers are the UDM, PCF and NEF."
		AllowedNFTypes: []string{"UDM", "PCF", "NEF"},
		// We have only the policy data of a UE. Table 6.1.6.2.6-1: "If not
		// provided, the UDR supports all data sets"; table 6.1.6.3.8-1: with a
		// subset "it shall also register the [...] PolicyData data set value".
		UDRInfo:    &sbi.UDRInfo{SupportedDataSets: []string{"POLICY", "P_UE"}},
		NFServices: []sbi.NFService{sbi.MakeService("nudr-dr", scheme, ourIP, s.cfg.BindPort, []string{"v1", "v2"})},
	}
}

// Deregister removes the UDM and the UDR from the NRF, for the shutdown.
func (s *Server) Deregister(ctx context.Context) {
	var wg sync.WaitGroup
	for _, reg := range []*sbi.Registration{&s.nrf, &s.udrNRF} {
		wg.Go(func() { reg.Deregister(ctx) })
	}
	wg.Wait()
}
