package rx

import (
	"context"
	"strings"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
)

// DiameterUnauthorizedNonEmergencySession is
// UNAUTHORIZED_NON_EMERGENCY_SESSION, Rx Experimental-Result-Code (TS 29.214
// §5.5): "The PCRF rejects a new Rx session setup because the session binding
// function associated a non-Emergency IMS session to an IP-CAN session
// established to an Emergency APN."
const DiameterUnauthorizedNonEmergencySession = uint32(5066)

// emergencyURN reports whether a Service-URN is "an emergency service URN,
// i.e. a top-level service type of "sos" ... and possibly additional
// sub-service information" (TS 29.214 §4.4.1). "urn:service:" is left out of
// the AVP (§5.3.23).
func emergencyURN(urn string) bool {
	top, _, _ := strings.Cut(urn, ".")
	return strings.EqualFold(top, "sos")
}

// signallingOnly reports whether an AAR is about the AF signalling path (TS
// 29.214 §4.4.5, §4.4.5A) and not an IMS service session: those clauses have
// no Service-URN and no refusal on an emergency APN.
func signallingOnly(components []MediaComponentDescription) bool {
	for _, mc := range components {
		if c := mergeComponent(nil, mc); c == nil || !c.signalling() {
			return false
		}
	}
	return len(components) > 0
}

// emergencyARP is the ARP of the calls on an emergency APN. TS 29.212
// §4.5.15.2.2.2: the Priority-Level, and the pre-emption values, "shall be
// assigned ... as required by local operator policies", here the ARP of the
// APN record. Without a record the calls keep the ARP of the media type.
func (h *Handlers) emergencyARP(ctx context.Context, apn string) *gx.ARP {
	rec, err := h.store.GetAPNByName(ctx, apn)
	if err != nil {
		h.log.Warn("rx: no ARP for emergency calls: APN record not read", zap.String("apn", apn), zap.Error(err))
		return nil
	}
	arp := gx.APNARP(rec)
	return &arp
}
