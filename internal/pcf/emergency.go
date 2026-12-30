package pcf

// emergency.go -- IMS emergency sessions (TS 29.512 §4.2.2.9, §4.2.3.9; TS
// 29.514 §4.2.2.18, Annex B.1).

import "strings"

// WithEmergencyDNNs gives the PCF the operator's Emergency DNNs: "The PCF
// shall detect that a PDU session is restricted to IMS Emergency services when
// the "dnn" attribute ... includes a data network identifier that matches one
// of the Emergency DNs from the configurable list" (TS 29.512 §4.2.2.9). They
// are the emergency APNs of the PCRF: a DNN is an APN.
func (s *Server) WithEmergencyDNNs(is func(dnn string) bool) *Server {
	s.emergencyDNN = is
	return s
}

func (s *Server) isEmergencyDNN(dnn string) bool {
	return s.emergencyDNN != nil && s.emergencyDNN(dnn)
}

// emergencyURN reports whether servUrn is "an emergency service URN, i.e. a
// top-level service type of "sos" as specified in IETF RFC 5031 and possibly
// additional sub-service information" (TS 29.514 Annex B.1). Annex B.5 sends
// "sos"; the whole URN is taken too.
func emergencyURN(urn string) bool {
	const prefix = "urn:service:"
	if len(urn) > len(prefix) && strings.EqualFold(urn[:len(prefix)], prefix) {
		urn = urn[len(prefix):]
	}
	top, _, _ := strings.Cut(urn, ".")
	return strings.EqualFold(top, "sos")
}

// callARP is the ARP of the calls on an emergency PDU session, nil on others.
// TS 29.512 §4.2.3.9.1: priority and pre-emption "shall be assigned values ...
// as required by local operator policies", here those of the APN record, which
// the default QoS flow has too.
func (a *smPolicyAssociation) callARP() *arp {
	if q := a.Decision.SessRules[defaultSessRuleID].DefQos; a.Emergency && q != nil {
		return q.Arp
	}
	return nil
}
