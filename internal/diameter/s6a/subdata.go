package s6a

import (
	"net"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// avpIMSVoiceOverPSSessions is AVP 1291 (3GPP TS 29.272 §7.3.132).
// V-bit set, M-bit clear per spec.
const avpIMSVoiceOverPSSessions = uint32(1291)

// appendSubscriptionDataAVPs adds a Subscription-Data grouped AVP to msg,
// populated from sd. Used by both buildULA (ULR response) and SendIDR.
func appendSubscriptionDataAVPs(msg *diam.Message, sd *SubscriptionData) {
	subAVPs := []*diam.AVP{
		diam.NewAVP(avp.SubscriberStatus, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(sd.SubscriberStatus)),
		diam.NewAVP(avp.NetworkAccessMode, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(sd.NetworkAccessMode)),
		diam.NewAVP(avp.AccessRestrictionData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(sd.AccessRestrictionData)),
		diam.NewAVP(avp.SubscribedPeriodicRAUTAUTimer, avp.Vbit, Vendor3GPP, datatype.Unsigned32(sd.SubscribedPeriodicRAUTAUTimer)),
		diam.NewAVP(avp.AMBR, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.MaxRequestedBandwidthDL, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(sd.AMBR.MaxRequestedBandwidthDL)),
			diam.NewAVP(avp.MaxRequestedBandwidthUL, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(sd.AMBR.MaxRequestedBandwidthUL)),
		}}),
	}
	if len(sd.MSISDN) > 0 {
		subAVPs = append(subAVPs, diam.NewAVP(avp.MSISDN, avp.Mbit|avp.Vbit, Vendor3GPP, sd.MSISDN))
	}
	if sd.IMSVoiceOverPSSessions >= 0 {
		subAVPs = append(subAVPs, diam.NewAVP(avpIMSVoiceOverPSSessions, avp.Vbit, Vendor3GPP,
			datatype.Enumerated(sd.IMSVoiceOverPSSessions)))
	}
	// Operator-Determined-Barring (TS 29.272 §7.3.30) is only meaningful — and
	// must only be emitted — while Subscriber-Status indicates barring is
	// active. A zero mask means "not barred", so it is also omitted then.
	if sd.SubscriberStatus == int32(models.SubscriberStatusOperatorDeterminedBarring) && sd.OperatorDeterminedBarring != 0 {
		subAVPs = append(subAVPs, diam.NewAVP(avp.OperatorDeterminedBarring, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.Unsigned32(sd.OperatorDeterminedBarring)))
	}

	profAVPs := []*diam.AVP{
		diam.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(sd.APNConfigurationProfile.ContextIdentifier)),
		diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(sd.APNConfigurationProfile.AllAPNConfigurationsIncludedIndicator)),
	}
	for _, a := range sd.APNConfigurationProfile.APNConfiguration {
		apnAVPs := []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(a.ContextIdentifier)),
		}
		// Served-Party-IP-Address (AVP 848) carries a static UE address for this
		// APN. Only emit it when a valid static IP is configured; otherwise the
		// MME/PGW allocates dynamically. Encoded inside this APN-Configuration so
		// addresses never leak between APNs.
		if ip := net.ParseIP(a.ServedPartyIPAddress); ip != nil {
			apnAVPs = append(apnAVPs, diam.NewAVP(avp.ServedPartyIPAddress, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Address(ip)))
		}
		apnAVPs = append(apnAVPs,
			diam.NewAVP(avp.PDNType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(a.PDNType)),
			diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(a.ServiceSelection)),
			diam.NewAVP(avp.EPSSubscribedQoSProfile, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.QoSClassIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(a.EPSSubscribedQoSProfile.QoSClassIdentifier)),
				diam.NewAVP(avp.AllocationRetentionPriority, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avp.PriorityLevel, avp.Vbit, Vendor3GPP, datatype.Unsigned32(a.EPSSubscribedQoSProfile.AllocationRetentionPriority.PriorityLevel)),
					diam.NewAVP(avp.PreemptionCapability, avp.Vbit, Vendor3GPP, datatype.Enumerated(a.EPSSubscribedQoSProfile.AllocationRetentionPriority.PreemptionCapability)),
					diam.NewAVP(avp.PreemptionVulnerability, avp.Vbit, Vendor3GPP, datatype.Enumerated(a.EPSSubscribedQoSProfile.AllocationRetentionPriority.PreemptionVulnerability)),
				}}),
			}}),
		)
		// PDN GW identity, in TS 29.272 §7.3.35 ABNF order: MIP6-Agent-Info,
		// Visited-Network-Identifier, PDN-GW-Allocation-Type. The MME uses it
		// for a handover attach / PDN connection with request type
		// "handover" (TS 23.401 §5.3.2.1, TS 23.402 §8.2).
		apnAVPs = appendPGWIdentityAVPs(apnAVPs, a.PGW)
		apnAVPs = append(apnAVPs,
			diam.NewAVP(avp.AMBR, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.MaxRequestedBandwidthDL, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(a.AMBR.MaxRequestedBandwidthDL)),
				diam.NewAVP(avp.MaxRequestedBandwidthUL, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(a.AMBR.MaxRequestedBandwidthUL)),
			}}),
		)
		if a.TGPPChargingCharacteristics != "" {
			apnAVPs = append(apnAVPs, diam.NewAVP(avp.TGPPChargingCharacteristics, avp.Vbit, Vendor3GPP, datatype.UTF8String(a.TGPPChargingCharacteristics)))
		}
		// CIoT/NIDD AVPs (TS 29.272 §7.3.204-209, §7.3.222). V-bit only, no
		// M-bit, per their AVP flag rules. applyCIoTConfig (ulr.go) already
		// enforces the presence dependencies below, but the emission code
		// re-checks them so this function's correctness doesn't rely on the
		// caller having done so.
		if a.NonIPPDN {
			apnAVPs = append(apnAVPs, diam.NewAVP(avpNonIPPDNTypeIndicator, avp.Vbit, Vendor3GPP, datatype.Enumerated(1)))
			apnAVPs = append(apnAVPs, diam.NewAVP(avpNonIPDataDeliveryMechanism, avp.Vbit, Vendor3GPP, datatype.Enumerated(a.NIDDMechanism)))
			if a.NIDDMechanism == models.NIDDMechanismSCEFBased {
				if a.SCEFID != "" {
					apnAVPs = append(apnAVPs, diam.NewAVP(avpSCEFID, avp.Vbit, Vendor3GPP, datatype.DiameterIdentity(a.SCEFID)))
				}
				if a.SCEFRealm != "" {
					apnAVPs = append(apnAVPs, diam.NewAVP(avpSCEFRealm, avp.Vbit, Vendor3GPP, datatype.DiameterIdentity(a.SCEFRealm)))
				}
			}
			if a.RDSSet {
				apnAVPs = append(apnAVPs, diam.NewAVP(avpRDSIndicator, avp.Vbit, Vendor3GPP, datatype.Enumerated(a.RDSIndicator)))
			}
		}
		if a.PreferredDataMode != 0 {
			apnAVPs = append(apnAVPs, diam.NewAVP(avpPreferredDataMode, avp.Vbit, Vendor3GPP, datatype.Unsigned32(a.PreferredDataMode)))
		}
		profAVPs = append(profAVPs, diam.NewAVP(avp.APNConfiguration, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: apnAVPs}))
	}
	subAVPs = append(subAVPs, diam.NewAVP(avp.APNConfigurationProfile, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: profAVPs}))
	msg.NewAVP(avp.SubscriptionData, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: subAVPs})
}

// appendPGWIdentityAVPs adds MIP6-Agent-Info, Visited-Network-Identifier and
// PDN-GW-Allocation-Type for p. Nothing is added when p is nil or names no
// encodable PGW, and PDN-GW-Allocation-Type is never sent without
// MIP6-Agent-Info (it qualifies that AVP, TS 29.272 §7.3.44).
func appendPGWIdentityAVPs(apnAVPs []*diam.AVP, p *APNPGWIdentity) []*diam.AVP {
	if p == nil {
		return apnAVPs
	}
	mip6 := avputil.NewMIP6AgentInfoAVP(p.MIP6AgentInfo)
	if mip6 == nil {
		return apnAVPs
	}
	apnAVPs = append(apnAVPs, mip6)
	if p.VisitedNetworkIdentifier != "" {
		apnAVPs = append(apnAVPs, diam.NewAVP(avp.VisitedNetworkIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(p.VisitedNetworkIdentifier)))
	}
	return append(apnAVPs, diam.NewAVP(avp.PDNGWAllocationType, avp.Mbit|avp.Vbit, Vendor3GPP,
		datatype.Enumerated(p.AllocationType)))
}
