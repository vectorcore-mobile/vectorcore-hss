package fivegc

import (
	"crypto/tls"
	"fmt"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// Warn logs settings that a standard NRF or NF refuses. They do not stop the
// start: others, such as the Open5GS NRF, take them, and the 4G HSS is in the
// same process.
func Warn(cfg *config.Config, log *zap.Logger) {
	type nf struct {
		enabled                         bool
		nrf, fqdn, cert, key, clientKey string
	}
	keys, certs, noName := map[string]bool{"": true}, map[string]bool{}, false
	for _, n := range []nf{
		{cfg.UDM.Enabled, cfg.UDM.NRFAddress, cfg.UDM.FQDN, cfg.UDM.TLSCertFile, cfg.UDM.TLSKeyFile, cfg.UDM.SBIClient.TLSKeyFile},
		{cfg.PCF.Enabled, cfg.PCF.NRFAddress, cfg.PCF.FQDN, cfg.PCF.TLSCertFile, cfg.PCF.TLSKeyFile, cfg.PCF.SBIClient.TLSKeyFile},
		{cfg.AUSF.Enabled, cfg.AUSF.NRFAddress, cfg.AUSF.FQDN, cfg.AUSF.TLSCertFile, cfg.AUSF.TLSKeyFile, cfg.AUSF.SBIClient.TLSKeyFile},
	} {
		if !n.enabled {
			continue
		}
		for _, f := range []string{n.key, n.clientKey} {
			if keys[f] {
				continue
			}
			keys[f] = true
			if mode, exposed := sbi.KeyFileExposed(f); exposed {
				log.Warn("5gc: other users can read a TLS key file: use chmod 600",
					zap.String("file", f), zap.String("mode", fmt.Sprintf("%04o", mode)))
			}
		}
		switch {
		case n.cert == "":
		case n.fqdn == "":
			if n.nrf != "" && !noName {
				noName = true
				// TS 29.510 table 6.1.6.2.3-1 NOTE 8.
				log.Warn("5gc: TLS without 5gc.sbi.fqdn: a standard NRF refuses the registration of our NFs")
			}
		case !certs[n.cert+" "+n.fqdn]:
			certs[n.cert+" "+n.fqdn] = true
			// TS 33.310 §6.1.3c.3: the server certificate has "a DNS-ID with
			// the FQDN". One that cannot be read is an error of the listener.
			if pair, err := tls.LoadX509KeyPair(n.cert, n.key); err == nil {
				if err := pair.Leaf.VerifyHostname(n.fqdn); err != nil {
					log.Warn("5gc: the TLS certificate is not valid for 5gc.sbi.fqdn: other NFs refuse it",
						zap.String("file", n.cert), zap.String("fqdn", n.fqdn), zap.Error(err))
				}
			}
		}
	}
	for _, i := range []struct {
		enabled     bool
		setting, id string
	}{
		{cfg.UDM.Enabled, "5gc.udm.nf_instance_id", cfg.UDM.NFInstanceID},
		{cfg.UDM.Enabled, "5gc.udm.udr_nf_instance_id", cfg.UDM.UDRNFInstanceID},
		{cfg.PCF.Enabled, "5gc.pcf.nf_instance_id", cfg.PCF.NFInstanceID},
		{cfg.AUSF.Enabled, "5gc.ausf.nf_instance_id", cfg.AUSF.NFInstanceID},
	} {
		if i.enabled && i.id != "" && !sbi.IsUUIDv4(i.id) {
			log.Warn("5gc: an NF instance ID is not a UUID version 4: a standard NRF refuses the registration",
				zap.String("setting", i.setting), zap.String("id", i.id))
		}
	}
}
