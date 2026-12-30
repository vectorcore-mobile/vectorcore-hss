package rx

import (
	"sort"

	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
)

const (
	Vendor3GPP = uint32(10415)

	// Media-Type values (3GPP TS 29.214 §5.3.19)
	MediaTypeAudio   = 0
	MediaTypeVideo   = 1
	MediaTypeData    = 2
	MediaTypeControl = 4
	MediaTypeOther   = 0xFFFFFFFF

	// Flow-Usage values (3GPP TS 29.214 §5.3.12)
	FlowUsageRTCP         = 1
	FlowUsageAFSignalling = 2

	// Flow-Status values (TS 29.214 §5.3.11)
	flowStatusEnabledUplink   = 0
	flowStatusEnabledDownlink = 1
	flowStatusEnabled         = 2
	flowStatusDisabled        = 3
	flowStatusRemoved         = 4

	// SIP-Forking-Indication SEVERAL_DIALOGUES (TS 29.214 §5.3.22)
	sipForkingSeveralDialogues = 1

	// Subscription-Id-Type values
	SubscriptionIDTypeIMSI   = 1
	SubscriptionIDTypeMSISDN = 0
	SubscriptionIDTypeSIPURI = 2

	// Rx AVP codes (3GPP TS 29.214)
	avpAFApplicationIdentifier   = uint32(504)
	avpFlowStatus                = uint32(511)
	avpSpecificAction            = uint32(513)
	avpMaxRequestedBWDL          = uint32(515)
	avpMaxRequestedBWUL          = uint32(516)
	avpMediaComponentDescription = uint32(517)
	avpMediaComponentNumber      = uint32(518)
	avpMediaSubComponent         = uint32(519)
	avpMediaType                 = uint32(520)
	avpFlowDescription           = uint32(507)
	avpFlowNumber                = uint32(509)
	avpRRBandwidth               = uint32(521)
	avpRSBandwidth               = uint32(522)
	avpMinRequestedBWDL          = uint32(534)
	avpMinRequestedBWUL          = uint32(535)

	// Gx AVP codes reused for RAR construction (already registered by gx.LoadDict)
	avpGxChargingRuleInstall     = uint32(1001)
	avpGxChargingRuleRemove      = uint32(1002)
	avpGxChargingRuleDefinition  = uint32(1003)
	avpGxChargingRuleName        = uint32(1005)
	avpGxFlowInformation         = uint32(1058)
	avpGxFlowStatus              = uint32(511)
	avpGxQoSInformation          = uint32(1016)
	avpGxGuaranteedBitrateDL     = uint32(1025)
	avpGxGuaranteedBitrateUL     = uint32(1026)
	avpGxQoSClassIdentifier      = uint32(1028)
	avpGxAllocationRetentionPri  = uint32(1034)
	avpGxPrecedence              = uint32(1010)
	avpGxPriorityLevel           = uint32(1046)
	avpGxPreemptionCapability    = uint32(1047)
	avpGxPreemptionVulnerability = uint32(1048)
	avpGxFlowDirection           = uint32(1080)

	// Pre-Emption-Capability/Vulnerability values (3GPP TS 29.212 §5.3.47/5.3.48)
	// 0 = ENABLED, 1 = DISABLED
	preemptionCapabilityDisabled   = uint32(1)
	preemptionVulnerabilityEnabled = uint32(0)

	// Flow-Direction values (3GPP TS 29.212 §5.3.65)
	flowDirectionDownlink      = uint32(1)
	flowDirectionUplink        = uint32(2)
	flowDirectionBidirectional = uint32(3)

	// Re-Auth-Request-Type values (RFC 6733)
	reAuthRequestTypeAuthorizeOnly = uint32(0)

	// Gx application ID used when sending RAR to PGW
	appIDGx = uint32(16777238)

	// RAR command code (RFC 6733 §8.3.6)
	cmdRAR = uint32(258)
)

// AAR is the parsed AA-Request from the P-CSCF.
type AAR struct {
	SessionID        datatype.UTF8String         `avp:"Session-Id"`
	OriginHost       datatype.DiameterIdentity   `avp:"Origin-Host"`
	OriginRealm      datatype.DiameterIdentity   `avp:"Origin-Realm"`
	DestinationRealm datatype.DiameterIdentity   `avp:"Destination-Realm"`
	SubscriptionIDs  []SubscriptionID            `avp:"Subscription-Id"`
	FramedIPAddress  datatype.OctetString        `avp:"Framed-IP-Address"`
	CalledStationID  datatype.UTF8String         `avp:"Called-Station-Id"`
	MediaComponents  []MediaComponentDescription `avp:"Media-Component-Description"`
	RxRequestType    datatype.Enumerated         `avp:"Rx-Request-Type"`
	SpecificActions  []datatype.Enumerated       `avp:"Specific-Action"`
	SIPForking       datatype.Enumerated         `avp:"SIP-Forking-Indication"`
	ServiceURN       datatype.OctetString        `avp:"Service-URN"`
}

// STR is the parsed Session-Termination-Request from the P-CSCF.
type STR struct {
	SessionID        datatype.UTF8String       `avp:"Session-Id"`
	OriginHost       datatype.DiameterIdentity `avp:"Origin-Host"`
	OriginRealm      datatype.DiameterIdentity `avp:"Origin-Realm"`
	DestinationRealm datatype.DiameterIdentity `avp:"Destination-Realm"`
	TerminationCause datatype.Enumerated       `avp:"Termination-Cause"`
}

// MediaSubComponent carries per-flow IP filter rules derived from SDP.
type MediaSubComponent struct {
	FlowNumber       datatype.Unsigned32     `avp:"Flow-Number"`
	FlowDescriptions []datatype.IPFilterRule `avp:"Flow-Description"`
	FlowUsage        *datatype.Enumerated    `avp:"Flow-Usage"`
	MaxRequestedBWDL *datatype.Unsigned32    `avp:"Max-Requested-Bandwidth-DL"`
	MaxRequestedBWUL *datatype.Unsigned32    `avp:"Max-Requested-Bandwidth-UL"`
	FlowStatus       *datatype.Enumerated    `avp:"Flow-Status"`
}

// MediaComponentDescription carries SDP-derived media stream info from the P-CSCF.
type MediaComponentDescription struct {
	MediaComponentNumber datatype.Unsigned32  `avp:"Media-Component-Number"`
	MediaSubComponents   []MediaSubComponent  `avp:"Media-Sub-Component"`
	MediaType            *datatype.Enumerated `avp:"Media-Type"`
	MaxRequestedBWDL     *datatype.Unsigned32 `avp:"Max-Requested-Bandwidth-DL"`
	MaxRequestedBWUL     *datatype.Unsigned32 `avp:"Max-Requested-Bandwidth-UL"`
	MinRequestedBWDL     datatype.Unsigned32  `avp:"Min-Requested-Bandwidth-DL"`
	MinRequestedBWUL     datatype.Unsigned32  `avp:"Min-Requested-Bandwidth-UL"`
	RRBandwidth          *datatype.Unsigned32 `avp:"RR-Bandwidth"`
	RSBandwidth          *datatype.Unsigned32 `avp:"RS-Bandwidth"`
	FlowStatus           *datatype.Enumerated `avp:"Flow-Status"`
}

type SubscriptionID struct {
	Type datatype.Enumerated `avp:"Subscription-Id-Type"`
	Data datatype.UTF8String `avp:"Subscription-Id-Data"`
}

// rxSession records the state of an active Rx session so we can remove
// dedicated bearer rules when the session is torn down (STR).
// IP-CAN_SESSION_NOT_AVAILABLE, Rx Experimental-Result-Code (TS 29.214 §5.5).
const DiameterIPCANSessionNotAvailable = uint32(5065)

// FILTER_RESTRICTIONS, Rx Experimental-Result-Code (TS 29.214 §5.5.3).
const DiameterFilterRestrictions = uint32(5062)

type rxSession struct {
	imsi        string
	gxSessionID string // PCRFSessionID from serving_apn → used in Gx RAR
	pgwPeer     string // ServingPGWPeer → connTracker key
	pgwRealm    string // ServingPGWRealm
	// components maps each installed PCC rule to its Media-Component-Number
	// (one rule per media component and Flow-Status); allocated marks the rules whose
	// resource allocation the PCEF confirmed (TS 29.212 §4.5.2).
	components map[string]uint32
	// service is the Service Information by Media-Component-Number.
	service map[uint32]*serviceComponent
	// forked: it covers several SIP dialogues (TS 29.214 §A.3.1).
	forked    bool
	allocated map[string]bool
	// chargingIDs are the access network charging identifiers of rules the
	// AF was told, chargingIDSent that it was told the Gx session's.
	chargingIDs    map[string]string
	chargingIDSent bool
	// actions are the Specific-Actions of the initial AAR: "if the AF
	// requested a notification of the corresponding event at the initial
	// authorisation of the AF session" (TS 29.213 §4.3.1.x step 7).
	actions map[uint32]bool
	afHost  string // AAR Origin-Host: Destination-Host of an ASR
	afRealm string // AAR Origin-Realm: Destination-Realm of an ASR
	// arp is the ARP of all rules of a session on an emergency APN; nil: that
	// of the media type.
	arp     *gx.ARP
	aborted bool // the Gx session ended and an ASR was sent (TS 29.214 §4.4.6.1)
}

// Abort-Cause AVP code (TS 29.214 §5.3.1).
const avpAbortCause = uint32(500)

// ruleNames returns the PCC rules of the session, sorted.
func (s *rxSession) ruleNames() []string {
	out := make([]string, 0, len(s.components))
	for n := range s.components {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
