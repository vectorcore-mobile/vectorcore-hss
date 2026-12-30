package gx

import (
	"encoding/hex"
	"net"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// Access information of a Gx session for the AF (TS 29.214 §4.4.1,
// §4.4.6.4, §4.4.6.5).
const (
	AVPIPCANType                       = uint32(1027) // §5.3.27, Enumerated, M,V
	AVPRATType                         = uint32(1032) // §5.3.31, Enumerated, V
	AVPANGWAddress                     = uint32(1050) // §5.3.49, Address, V
	AVPAccessNetworkChargingAddress    = uint32(501)  // TS 29.214 §5.3.2, Address, M,V
	AVPAccessNetworkChargingIDValue    = uint32(503)  // TS 29.214 §5.3.4, OctetString, M,V
	avpAccessNetworkChargingIdentifier = uint32(1022) // §5.3.22, Grouped, M,V
	avpIPCANSessionChargingScope       = uint32(2827) // §5.3.114

	// AVPChargingCorrelationIndicator with ChargingIdentifierRequired in a
	// Charging-Rule-Install asks for the rules' charging identifier (§5.3.67).
	AVPChargingCorrelationIndicator = uint32(1073)
	ChargingIdentifierRequired      = 0
)

// EventTriggers returns the Event-Triggers of every Gx session and more. The
// PCRF always asks for changes of the IP-CAN and RAT type, which it reports
// to the AF (TS 29.214 §4.4.6.4). "The PCRF shall provide the new complete
// list of applicable event triggers" each time (TS 29.212 §4.5.3).
func EventTriggers(more ...int) []*diam.AVP {
	var out []*diam.AVP
	for _, t := range append([]int{eventTriggerRATChange, eventTriggerIPCANChange}, more...) {
		out = append(out, diam.NewAVP(avpEventTrigger, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(t)))
	}
	return out
}

// RuleEventTriggers is EventTriggers for a Gx session with rules of the AF:
// resource allocation, and with chargingID the charging identifier (§4.5.4.4).
func RuleEventTriggers(chargingID bool) []*diam.AVP {
	if chargingID {
		return EventTriggers(EventTriggerSuccessfulResourceAllocation, eventTriggerChargingCorrelationExchange)
	}
	return EventTriggers(EventTriggerSuccessfulResourceAllocation)
}

// ChargingID is an access network charging identifier for PCC rules.
type ChargingID struct {
	Value string
	Rules []string
}

// AccessReport is what a CCR-U says that the AF may want to know.
type AccessReport struct {
	// Info is the stored information, updated.
	Info models.AccessInfo
	// AccessChanged: the IP-CAN or RAT type "changes or becomes available"
	// (TS 29.214 §4.4.6.4); ANGWAddresses comes with it when applicable.
	AccessChanged bool
	ANGWAddresses []datatype.Address
	// ChargingIDChanged: Info.ChargingID is new. ChargingIDs are those of
	// single rules.
	ChargingIDChanged bool
	ChargingIDs       []ChargingID
}

// accessReport returns the access information of a CCR; stored is what
// earlier CCRs of the session said.
func accessReport(msg *diam.Message, stored models.AccessInfo) AccessReport {
	r := AccessReport{Info: stored}
	for _, a := range msg.AVP {
		if a.VendorID != Vendor3GPP {
			continue
		}
		switch v := a.Data.(type) {
		case datatype.Enumerated:
			n := int(v)
			switch a.Code {
			case AVPIPCANType:
				r.AccessChanged = r.AccessChanged || stored.IPCANType == nil || *stored.IPCANType != n
				r.Info.IPCANType = &n
			case AVPRATType:
				r.AccessChanged = r.AccessChanged || stored.RATType == nil || *stored.RATType != n
				r.Info.RATType = &n
			}
		case datatype.Address:
			switch a.Code {
			case AVPANGWAddress:
				r.ANGWAddresses = append(r.ANGWAddresses, v)
			case AVPAccessNetworkChargingAddress:
				if ip := net.IP(v); ip.To16() != nil {
					s := ip.String()
					r.Info.ChargingAddress = &s
				}
			}
		case *diam.GroupedAVP:
			if a.Code == avpAccessNetworkChargingIdentifier {
				r.addChargingID(v, stored)
			}
		}
	}
	return r
}

// addChargingID reads an Access-Network-Charging-Identifier-Gx (§5.3.22).
// The identifier is that of the whole session only with
// IP-CAN-Session-Charging-Scope (§4.5.4.4, case 1). Without it and without
// rule names, as in a CCR-I, it is the default bearer's.
func (r *AccessReport) addChargingID(g *diam.GroupedAVP, stored models.AccessInfo) {
	var id ChargingID
	session := false
	for _, c := range g.AVP {
		switch c.Code {
		case AVPAccessNetworkChargingIDValue:
			if v, ok := c.Data.(datatype.OctetString); ok {
				id.Value = string(v)
			}
		case avpChargingRuleName:
			if v, ok := c.Data.(datatype.OctetString); ok {
				id.Rules = append(id.Rules, string(v))
			}
		case avpIPCANSessionChargingScope:
			session = true
		}
	}
	// 255 characters of hex in the database; an identifier is 4 octets (TS
	// 29.274 Charging ID) or a short string.
	if id.Value == "" || len(id.Value) > 127 {
		return
	}
	if session {
		s := hex.EncodeToString([]byte(id.Value))
		r.ChargingIDChanged = stored.ChargingID == nil || *stored.ChargingID != s
		r.Info.ChargingID = &s
	} else if len(id.Rules) > 0 {
		r.ChargingIDs = append(r.ChargingIDs, id)
	}
}
