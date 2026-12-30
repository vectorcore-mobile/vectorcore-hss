package gx

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// PCC rule reporting (TS 29.212 §4.5.2, §4.5.6, §4.5.12).
const (
	AVPChargingRuleReport             = uint32(1018) // §5.3.18, Grouped, M,V
	AVPPCCRuleStatus                  = uint32(1019) // §5.3.19, Enumerated, M,V
	AVPRuleFailureCode                = uint32(1031) // §5.3.38, Enumerated, M,V
	AVPResourceAllocationNotification = uint32(1063) // §5.3.50, Enumerated, V
	AVPEventTrigger                   = avpEventTrigger

	// PCC-Rule-Status values (§5.3.19).
	PCCRuleStatusActive              = 0
	PCCRuleStatusInactive            = 1
	PCCRuleStatusTemporarilyInactive = 2

	// Event-Trigger values (§5.3.7).
	EventTriggerSuccessfulResourceAllocation = 22
	eventTriggerRATChange                    = 2
	eventTriggerIPCANChange                  = 7
	eventTriggerChargingCorrelationExchange  = 28
	eventTriggerResourceModificationRequest  = 23

	// DIAMETER_ERROR_TRAFFIC_MAPPING_INFO_REJECTED (§5.5.3).
	diameterErrorTrafficMappingInfoRejected = 5144
	// Resource-Allocation-Notification ENABLE_NOTIFICATION (§5.3.50).
	ResourceAllocationNotificationEnable = 0
)

// hasEventTrigger reports whether the PCEF gave trigger in a CCR.
func hasEventTrigger(msg *diam.Message, trigger int) bool {
	for _, a := range msg.AVP {
		if v, ok := a.Data.(datatype.Enumerated); ok && a.Code == avpEventTrigger && a.VendorID == Vendor3GPP && int(v) == trigger {
			return true
		}
	}
	return false
}

// RuleReport is one Charging-Rule-Report (§5.3.18). Status and FailureCode
// are -1 when absent.
type RuleReport struct {
	Names       []string
	Status      int
	FailureCode int
}

// RuleReports returns the Charging-Rule-Report AVPs of a CCR or RAA, with
// their Charging-Rule-Name rules (Charging-Rule-Base-Name groups are
// predefined at the PCEF; this PCRF installs none).
func RuleReports(msg *diam.Message) []RuleReport {
	var out []RuleReport
	for _, a := range msg.AVP {
		if a.Code != AVPChargingRuleReport || a.VendorID != Vendor3GPP {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		r := RuleReport{Status: -1, FailureCode: -1}
		for _, c := range g.AVP {
			switch c.Code {
			case avpChargingRuleName:
				if v, ok := c.Data.(datatype.OctetString); ok {
					r.Names = append(r.Names, string(v))
				}
			case AVPPCCRuleStatus:
				if v, ok := c.Data.(datatype.Enumerated); ok {
					r.Status = int(v)
				}
			case AVPRuleFailureCode:
				if v, ok := c.Data.(datatype.Enumerated); ok {
					r.FailureCode = int(v)
				}
			}
		}
		out = append(out, r)
	}
	return out
}
