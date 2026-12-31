package sbi

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"go.uber.org/zap"
)

// ServerTLS returns the TLS setup of an SBI server. With a clientCAFile the
// other NF must show a certificate of one of these CAs. TS 33.501 §13.3.2.1: with
// TLS, "authentication provided by the transport layer protection solution
// shall be used for authentication between NFs".
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS cert: %w", err)
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}
	if clientCAFile != "" {
		if c.ClientCAs, err = loadCAs(clientCAFile); err != nil {
			return nil, fmt.Errorf("tls_client_ca_file: %w", err)
		}
		c.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return c, nil
}

// consumers are the NF types that may use each of our services, for the check
// of client certificates and for allowedNfTypes at the NRF: the consumers
// that the specifications name for the service, also those of operations we do
// not have. Exceptions: nudm-ueau, and the NSWOF in nausf-auth.
var consumers = map[string][]string{
	// It gives out authentication vectors. TS 23.502 table 5.2.3.1-1: the
	// consumer of Get and ResultConfirmation is the AUSF. Not the HSS
	// (GetHssAv) and the BSF (GetGbaAv) of TS 29.503 §5.4.2.1: we do not have
	// those operations.
	"nudm-ueau": {"AUSF"},
	// TS 29.503 §5.2.2.1; HSS: §5.2.2.2.20; 5G PKMF and PAnF: §5.2.2.2.22;
	// TSCTSF: §5.2.2.2.14.
	"nudm-sdm": {"AMF", "SMF", "SMSF", "GMLC", "NEF", "5G_DDNMF", "NWDAF", "DCCF", "AF", "HSS", "PKMF", "PANF", "TSCTSF"},
	// TS 29.503 §5.3.2.1; GMLC: §5.3.2.5.9; SMS-GMSC: TS 23.502 table 5.2.3.1-1.
	"nudm-uecm": {"AMF", "SMF", "SMSF", "NWDAF", "NEF", "NSSAAF", "DCCF", "HSS", "GMLC", "SMS_GMSC"},
	// TS 29.504 §4: "The known NF Service Consumers are the UDM, PCF and NEF."
	"nudr-dr": {"UDM", "PCF", "NEF"},
	// TS 29.509 §5.2.2; the UDM for deregister. Not the NSWOF (§5.2.2.2.3): our
	// AUSF has no authentication for NSWO.
	"nausf-auth": {"AMF", "UDM"},
	// TS 29.507 §4.1, TS 29.512 §4.1.
	"npcf-am-policy-control": {"AMF"},
	"npcf-smpolicycontrol":   {"SMF"},
	// TS 29.514 §4.1: AF, NEF, TSCTSF and the PCF for a UE. The P-CSCF (Annex B)
	// is an AF with an NF type of its own.
	"npcf-policyauthorization": {"AF", "PCSCF", "NEF", "TSCTSF", "PCF"},
}

// idPeNFTypes is the certificate extension of RFC 9310 §3.
var idPeNFTypes = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 34}

// certNFTypes returns the NF types in a certificate. TS 33.310 §6.1.3c.3: it
// "shall" have them. None if the extension is missing or damaged.
func certNFTypes(c *x509.Certificate) []string {
	for _, e := range c.Extensions {
		if !e.Id.Equal(idPeNFTypes) {
			continue
		}
		var types []string
		if rest, err := asn1.Unmarshal(e.Value, &types); err != nil || len(rest) > 0 {
			return nil
		}
		return types
	}
	return nil
}

// checkConsumer refuses a request if the NF types in the certificate of the
// sender do not allow it to use service. TS 33.501 §13.1.0: "The identities in
// the end entity certificates shall be used for authentication and policy
// checks"; §13.3.0: the producer "shall check authorization of the NF Service
// Consumer based on its local policy".
//
// There are verified chains exactly if the server wants client certificates
// (ServerTLS): crypto/tls refuses the connection otherwise. Without that
// setting, or without TLS, nothing is checked.
//
// An SCP may use everything: with it, authentication of the consumer is
// "implicit" (§13.3.2.2), and what an SCP may do is "local authorization
// policy" (§13.3.6). Only an access token tells which NF is behind it.
func checkConsumer(service string, log *zap.Logger, next http.Handler) http.Handler {
	allowed := consumers[service] // nil refuses all but the SCP
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		cert := r.TLS.VerifiedChains[0][0]
		types := certNFTypes(cert)
		if slices.Contains(types, "SCP") || slices.ContainsFunc(types, func(t string) bool { return slices.Contains(allowed, t) }) {
			next.ServeHTTP(w, r)
			return
		}
		log.Warn("sbi: the client certificate does not allow the service", append(RequestMetaFromContext(r.Context()).LogFields(),
			zap.String("service", service), zap.Strings("certificate_nf_types", types),
			zap.String("certificate", cert.Subject.String()), zap.String("path", r.URL.Path))...)
		// TS 33.501 §13.3.2.4 leaves the answer to us; no cause of TS 29.500
		// table 5.2.7.2-1 is for this.
		writeHTTPProblem(w, http.StatusForbidden, "", "the NF type in the client certificate may not use this service")
	})
}

// serviceName is the API name in the base path /{apiName}/{apiVersion}.
func serviceName(base string) string {
	name, _, _ := strings.Cut(strings.TrimPrefix(base, "/"), "/")
	return name
}
