package sh

import "github.com/fiorix/go-diameter/v4/diam/datatype"

const (
	AppIDSh    = uint32(16777217)
	Vendor3GPP = uint32(10415)

	DiameterErrorUserUnknown          = uint32(5001)
	DiameterErrorUserDataNotAvailable = uint32(5007) // subscriber exists but requested data not stored
	// DiameterErrorUserDataCannotBeRead: "The requested user data is not
	// allowed to be read" (TS 29.329 §6.2.2.3).
	DiameterErrorUserDataCannotBeRead = uint32(5102)
	// DiameterErrorOperationNotAllowed (TS 29.329 §6.2.2.2, 5101).
	DiameterErrorOperationNotAllowed = uint32(5101)
	// DiameterErrorFeatureUnsupported (TS 29.329 §6.2.2.8, 5011, defined in
	// TS 29.229 §6.2.2.11).
	DiameterErrorFeatureUnsupported = uint32(5011)
	// DiameterErrorIdentitiesDontMatch (TS 29.329 §6.2.2.12, 5002).
	DiameterErrorIdentitiesDontMatch = uint32(5002)

	// TS 29.329 §6.2.2 (permanent) and §6.2.3 (transient) result codes.
	DiameterErrorUserDataNotRecognized    = uint32(5100) // §6.2.2.1
	DiameterErrorUserDataCannotBeModified = uint32(5103) // §6.2.2.4
	DiameterErrorUserDataCannotBeNotified = uint32(5104) // §6.2.2.5
	DiameterErrorTooMuchData              = uint32(5008) // §6.2.2.6
	DiameterErrorTransparentDataOutOfSync = uint32(5105) // §6.2.2.7
	DiameterErrorSubsDataAbsent           = uint32(5106) // §6.2.2.9
	DiameterPriorUpdateInProgress         = uint32(4101) // §6.2.3.2

	// Identity-Set values (TS 29.329 §6.3.10).
	IdentitySetAll        = int32(0)
	IdentitySetRegistered = int32(1)
	IdentitySetImplicit   = int32(2)
	IdentitySetAlias      = int32(3)

	// Data-Reference values (3GPP TS 29.328 §6.3.2)
	DataReferenceRepositoryData        = int32(0)
	DataReferenceIMSPublicIdentity     = int32(10)
	DataReferenceIMSUserState          = int32(11)
	DataReferenceSCSCFName             = int32(12)
	DataReferenceInitialFilterCriteria = int32(13)
	DataReferenceLocationInformation   = int32(14)
	DataReferenceUserState             = int32(15)
	DataReferenceMSISDN                = int32(17)

	avpUserIdentity   = uint32(700)
	avpMSISDN         = uint32(701)
	avpUserData       = uint32(702) // Sh-User-Data (TS 29.329); NOT 606 which is Cx-User-Data (TS 29.229)
	avpDataReference  = uint32(703)
	avpServerName     = uint32(602) // TS 29.329 §6.3.9
	avpIdentitySet    = uint32(708) // TS 29.329 §6.3.10
	avpPublicIdentity = uint32(601)

	// Service-Indication: TS 29.329 §6.3.5 and table 6.3.1, code 704,
	// OctetString.
	avpServiceIndication = uint32(704)

	// Sh-Subs-Notif AVPs (TS 29.329 table 6.3.1).
	avpSubsReqType         = uint32(705) // §6.3.6, Enumerated
	avpExpiryTime          = uint32(709) // §6.3.16, Time
	avpSendDataIndication  = uint32(710) // §6.3.17, Enumerated
	avpOneTimeNotification = uint32(712) // §6.3.22, Enumerated

	// Subs-Req-Type values (§6.3.6).
	SubsReqTypeSubscribe   = int32(0)
	SubsReqTypeUnsubscribe = int32(1)
	// Send-Data-Indication USER_DATA_REQUESTED (§6.3.17).
	SendDataIndicationUserDataRequested = int32(1)
)

type UserIdentity struct {
	PublicIdentity datatype.UTF8String  `avp:"Public-Identity,omitempty"`
	MSISDN         datatype.OctetString `avp:"MSISDN,omitempty"`
}

type UDR struct {
	SessionID        datatype.UTF8String       `avp:"Session-Id"`
	OriginHost       datatype.DiameterIdentity `avp:"Origin-Host,omitempty"`
	OriginRealm      datatype.DiameterIdentity `avp:"Origin-Realm,omitempty"`
	UserIdentity     *UserIdentity             `avp:"User-Identity,omitempty"`
	DataReference    datatype.Enumerated       `avp:"Data-Reference,omitempty"`
	AuthSessionState int32                     `avp:"Auth-Session-State,omitempty"`
}
