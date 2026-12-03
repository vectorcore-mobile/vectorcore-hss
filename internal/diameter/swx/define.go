package swx

import "github.com/fiorix/go-diameter/v4/diam/datatype"

const (
	AppIDSWx   = uint32(16777265)
	Vendor3GPP = uint32(10415)

	// Non-3GPP-IP-Access values
	Non3GPPAccessAllowed = 0
	Non3GPPAccessBarred  = 1

	// Non-3GPP-IP-Access-APN values
	Non3GPPAPNsEnable  = 0
	Non3GPPAPNsDisable = 1

	// AN-Trusted values
	ANTrusted   = 0
	ANUntrusted = 1

	// AVP codes
	avpConfidentialityKey = uint32(625)
	avpIntegrityKey       = uint32(626)
	avpNon3GPPUserData    = uint32(1500)
	avpNon3GPPIPAccess    = uint32(1501)
	avpNon3GPPIPAccessAPN = uint32(1502)
	avpANTrusted          = uint32(1503)
	avpANID               = uint32(1504)

	// TS 29.273 §8.2.3.21 / §8.2.3.24
	avpAAAFailureIndication = uint32(1518)
	avp3GPPAAAServerName    = uint32(318)

	// Shared AVP codes (defined in Cx dict, used here by code)
	avpSIPNumberAuthItems       = uint32(607)
	avpSIPAuthenticationScheme  = uint32(608)
	avpSIPAuthenticate          = uint32(609)
	avpSIPAuthorization         = uint32(610)
	avpSIPAuthenticationContext = uint32(611)
	avpSIPItemNumber            = uint32(613)
	avpSIPAuthDataItem          = uint32(612)
	avpServerAssignmentType     = uint32(614)
	avpRATType                  = uint32(1032)

	// Result codes
	DiameterErrorUserUnknown              = uint32(5001)
	DiameterErrorAuthSchemeNotSupported   = uint32(5421)
	DiameterAuthenticationDataUnavailable = uint32(4181)
)

// SWx registration result codes (TS 29.229 §6.2.2, used per TS 29.273 §10.3).
const (
	DiameterErrorIdentityNotRegistered     = uint32(5003)
	DiameterErrorIdentityAlreadyRegistered = uint32(5005)
	DiameterErrorUserNoNon3GPPSubscription = uint32(5450) // TS 29.273 §10.3.6
)

const (
	schemeEAPAKA             = "EAP-AKA"
	schemeEAPAKAPrime        = "EAP-AKA'"
	schemeEAPAKAPrimeUnicode = "EAP-AKA′"
	schemeEAPSIM             = "EAP-SIM"
)

type MARSIPAuthDataItem struct {
	SIPAuthenticationScheme  datatype.UTF8String  `avp:"SIP-Authentication-Scheme,omitempty"`
	SIPAuthorization         datatype.OctetString `avp:"SIP-Authorization,omitempty"`
	SIPAuthenticationContext datatype.OctetString `avp:"SIP-Authentication-Context,omitempty"`
}

type MAR struct {
	SessionID          datatype.UTF8String       `avp:"Session-Id"`
	OriginHost         datatype.DiameterIdentity `avp:"Origin-Host,omitempty"`
	OriginRealm        datatype.DiameterIdentity `avp:"Origin-Realm,omitempty"`
	UserName           datatype.UTF8String       `avp:"User-Name"`
	RATType            datatype.Enumerated       `avp:"RAT-Type,omitempty"`
	SIPNumberAuthItems datatype.Unsigned32       `avp:"SIP-Number-Auth-Items,omitempty"`
	SIPAuthDataItem    *MARSIPAuthDataItem       `avp:"SIP-Auth-Data-Item,omitempty"`
	ANID               datatype.UTF8String       `avp:"ANID,omitempty"`
	ANTrusted          datatype.Enumerated       `avp:"AN-Trusted,omitempty"`
	AuthSessionState   int32                     `avp:"Auth-Session-State,omitempty"`
	// AAA-Failure-Indication bit 0: the previously assigned 3GPP AAA Server
	// is unavailable (TS 29.273 §8.2.3.21).
	AAAFailureIndication datatype.Unsigned32 `avp:"AAA-Failure-Indication,omitempty"`
}

type SAR struct {
	SessionID            datatype.UTF8String       `avp:"Session-Id"`
	OriginHost           datatype.DiameterIdentity `avp:"Origin-Host,omitempty"`
	OriginRealm          datatype.DiameterIdentity `avp:"Origin-Realm,omitempty"`
	UserName             datatype.UTF8String       `avp:"User-Name"`
	ServerAssignmentType datatype.Enumerated       `avp:"Server-Assignment-Type,omitempty"`
	AuthSessionState     int32                     `avp:"Auth-Session-State,omitempty"`
	// PGW_UPDATE fields (TS 29.273 §8.2.2.3). MIP6-Agent-Info is read with
	// avputil.FindMIP6AgentInfo rather than unmarshalled.
	ServiceSelection         datatype.UTF8String  `avp:"Service-Selection,omitempty"`
	ContextIdentifier        datatype.Unsigned32  `avp:"Context-Identifier,omitempty"`
	VisitedNetworkIdentifier datatype.OctetString `avp:"Visited-Network-Identifier,omitempty"`
}
