package rx

import (
	"encoding/hex"
	"net"
	"slices"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// Telling the AF about the access of the UE: TS 29.214 §4.4.1, §4.4.2,
// §4.4.6.4 (IP-CAN type change) and §4.4.6.5 (access network charging
// information).

const (
	// Specific-Action values (TS 29.214 §5.3.13).
	specificActionChargingCorrelationExchange = 1
	specificActionIPCANChange                 = 6
	specificActionSuccessfulAllocation        = 8

	avpAccessNetworkChargingIdentifier = uint32(502) // §5.3.3, Grouped, M,V
)

// accessTypeAVPs are the IP-CAN-Type and RAT-Type AVPs. AN-Trusted, for a
// WLAN, is not kept.
func accessTypeAVPs(info models.AccessInfo) []*diam.AVP {
	var out []*diam.AVP
	if info.IPCANType != nil {
		out = append(out, diam.NewAVP(gx.AVPIPCANType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(*info.IPCANType)))
	}
	if info.RATType != nil {
		out = append(out, diam.NewAVP(gx.AVPRATType, avp.Vbit, Vendor3GPP, datatype.Enumerated(*info.RATType)))
	}
	return out
}

// chargingIDAVP is an Access-Network-Charging-Identifier (§5.3.3) for the
// components, or with none "for all flows within the AF session".
func chargingIDAVP(value string, components []uint32) *diam.AVP {
	avps := []*diam.AVP{diam.NewAVP(gx.AVPAccessNetworkChargingIDValue, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(value))}
	return diam.NewAVP(avpAccessNetworkChargingIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP,
		&diam.GroupedAVP{AVP: append(avps, flowsAVPs(components)...)})
}

func chargingAddressAVP(info models.AccessInfo) []*diam.AVP {
	if info.ChargingAddress == nil {
		return nil
	}
	ip := net.ParseIP(*info.ChargingAddress)
	if ip == nil {
		return nil
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return []*diam.AVP{diam.NewAVP(gx.AVPAccessNetworkChargingAddress, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Address(ip))}
}

// sessionChargingID returns the charging identifier of the whole IP-CAN
// session.
func sessionChargingID(info models.AccessInfo) (string, bool) {
	if info.ChargingID == nil {
		return "", false
	}
	b, err := hex.DecodeString(*info.ChargingID)
	return string(b), err == nil && len(b) > 0
}

// addAccessInfo adds to an AAA what the PCRF knows about the access: "shall
// include the Access-Network-Charging-Identifier(s) and may include the
// Access-Network-Charging-Address AVP, if they are available"; "shall also
// include the IP-CAN-Type AVP, if the PCRF has previously requested to be
// updated with this information in the PCEF" (it always does, see
// gx.EventTriggers), and then "the RAT-Type AVP" (§4.4.1, §4.4.2).
// AN-GW-Address is not included: the PCRF does not ask for updates of it.
// charging: the identifier has "not been yet supplied earlier to the AF".
func addAccessInfo(ans *diam.Message, info models.AccessInfo, charging bool) {
	if id, ok := sessionChargingID(info); ok && charging {
		ans.AddAVP(chargingIDAVP(id, nil))
		for _, a := range chargingAddressAVP(info) {
			ans.AddAVP(a)
		}
	}
	for _, a := range accessTypeAVPs(info) {
		ans.AddAVP(a)
	}
}

// GxAccessReport takes the news about the access of the Gx session
// gxSessionID (gx.Handlers.OnAccessReport). The CCA does not wait.
func (h *Handlers) GxAccessReport(gxSessionID string, report gx.AccessReport) {
	h.async(func() { h.applyAccessReport(gxSessionID, report) })
}

func (h *Handlers) applyAccessReport(gxSessionID string, r gx.AccessReport) {
	var send []func()
	h.mu.Lock()
	for sid, s := range h.sessions {
		if s.gxSessionID != gxSessionID || s.aborted {
			continue
		}
		sid, host, realm := sid, s.afHost, s.afRealm
		// §4.4.6.4: "the RAR from the PCRF shall include the Specific-Action
		// AVP for the subscribed event and include the IP-CAN-Type AVP,
		// RAT-Type AVP (if applicable) ... and AN-GW-Address AVP (if
		// applicable)".
		if r.AccessChanged && s.actions[specificActionIPCANChange] {
			avps := accessTypeAVPs(r.Info)
			for _, ip := range r.ANGWAddresses {
				avps = append(avps, diam.NewAVP(gx.AVPANGWAddress, avp.Vbit, Vendor3GPP, ip))
			}
			send = append(send, func() { h.sendRAR(sid, host, realm, specificActionIPCANChange, nil, avps...) })
		}
		// §4.4.6.5: "The RAR shall include the Specific-Action AVP set to the
		// value "CHARGING_CORRELATION_EXCHANGE" and shall include the assigned
		// Access-Network-Charging-Identifier(s) and may include the
		// Access-Network-Charging-Address AVP."
		if !s.actions[specificActionChargingCorrelationExchange] {
			continue
		}
		var ids []*diam.AVP
		if id, ok := sessionChargingID(r.Info); ok && r.ChargingIDChanged {
			ids = append(ids, chargingIDAVP(id, nil))
			s.chargingIDSent = true
		}
		for _, c := range r.ChargingIDs {
			var components []uint32
			for _, name := range c.Rules {
				// Each rule's identifier once.
				if mc, ok := s.components[name]; ok && s.chargingIDs[name] != c.Value {
					if s.chargingIDs == nil {
						s.chargingIDs = map[string]string{}
					}
					s.chargingIDs[name] = c.Value
					if !slices.Contains(components, mc) {
						components = append(components, mc)
					}
				}
			}
			if len(components) > 0 {
				ids = append(ids, chargingIDAVP(c.Value, components))
			}
		}
		if len(ids) > 0 {
			ids = append(ids, chargingAddressAVP(r.Info)...)
			send = append(send, func() {
				h.sendRAR(sid, host, realm, specificActionChargingCorrelationExchange, nil, ids...)
			})
		}
	}
	h.mu.Unlock()
	for _, f := range send {
		h.async(f)
	}
}
