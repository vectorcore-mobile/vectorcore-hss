package sh

import (
	"context"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/tbcd"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// normalizePublicIdentity strips URI scheme prefixes from a Sh Public-Identity
// so the bare number or IMSI can be matched against DB columns. Handles:
//
//	tel:+13342012832           → 13342012832
//	tel:3342012832             → 3342012832
//	sip:+13342012832@ims.mnc… → 13342012832
//	3342012832                 → 3342012832 (pass-through)
func normalizePublicIdentity(identity string) string {
	s := identity
	switch {
	case strings.HasPrefix(s, "tel:"):
		s = strings.TrimPrefix(s, "tel:")
	case strings.HasPrefix(s, "sips:"):
		s = strings.TrimPrefix(s, "sips:")
		if idx := strings.IndexByte(s, '@'); idx >= 0 {
			s = s[:idx]
		}
	case strings.HasPrefix(s, "sip:"):
		s = strings.TrimPrefix(s, "sip:")
		if idx := strings.IndexByte(s, '@'); idx >= 0 {
			s = s[:idx]
		}
	}
	return strings.TrimPrefix(s, "+")
}

// extractIdentity pulls the subscriber identity out of a User-Identity grouped
// AVP (code 700, vendor 10415). msg.Unmarshal does not reliably decode
// vendor-specific grouped AVPs via struct tags, so we use FindAVP + manual
// sub-AVP iteration instead. It returns an error for an MSISDN that is not
// valid TBCD (in the configured encoding). byMSISDN reports that the
// identity is the MSISDN AVP, not a Public-Identity.
func (h *Handlers) extractIdentity(msg *diam.Message) (identity string, byMSISDN bool, err error) {
	uiAVP, err := msg.FindAVP(avpUserIdentity, Vendor3GPP)
	if err != nil {
		return "", false, nil
	}
	grouped, ok := uiAVP.Data.(*diam.GroupedAVP)
	if !ok {
		return "", false, nil
	}
	for _, sub := range grouped.AVP {
		switch sub.Code {
		case avpPublicIdentity: // 601 — UTF8String
			if s, ok := sub.Data.(datatype.UTF8String); ok && len(s) > 0 {
				return string(s), false, nil
			}
		case avpMSISDN: // 701 — OctetString, TBCD-encoded
			if o, ok := sub.Data.(datatype.OctetString); ok && len(o) > 0 {
				d, err := h.decodeMSISDN([]byte(o))
				return d, true, err
			}
		}
	}
	return "", false, nil
}

// lookupIMSSubscriber tries to find an IMS subscriber using several identity
// forms: exact, normalized (scheme/+ stripped), and with a "tel:" prefix
// (for DBs that store MSISDNs with that prefix).
func (h *Handlers) lookupIMSSubscriber(ctx context.Context, identity string) (*models.IMSSubscriber, error) {
	// 1. Exact match.
	sub, err := h.store.GetIMSSubscriberByMSISDN(ctx, identity)
	if err == nil {
		return sub, nil
	}
	if err != repository.ErrNotFound {
		return nil, err
	}

	sub, err = h.store.GetIMSSubscriberByIMSI(ctx, identity)
	if err == nil {
		return sub, nil
	}
	if err != repository.ErrNotFound {
		return nil, err
	}

	// 2. Normalized form (strip tel:, sip:@domain, leading +).
	normalized := normalizePublicIdentity(identity)
	if normalized != identity {
		sub, err = h.store.GetIMSSubscriberByMSISDN(ctx, normalized)
		if err == nil {
			return sub, nil
		}
		if err != repository.ErrNotFound {
			return nil, err
		}

		sub, err = h.store.GetIMSSubscriberByIMSI(ctx, normalized)
		if err == nil {
			return sub, nil
		}
		if err != repository.ErrNotFound {
			return nil, err
		}
	}

	// 3. Try with "tel:" prefix in case the DB stores MSISDNs that way.
	telForm := "tel:" + normalized
	sub, err = h.store.GetIMSSubscriberByMSISDN(ctx, telForm)
	if err == nil {
		return sub, nil
	}
	if err != repository.ErrNotFound {
		return nil, err
	}

	return nil, repository.ErrNotFound
}

// UDR handles a User-Data-Request (Sh-Pull, TS 29.328 §6.1.1), under the Sh
// feature negotiation of TS 29.229 §7.2.1 (withFeatures).
func (h *Handlers) UDR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.udr)
}

func (h *Handlers) udr(_ diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var udr UDR
	if err := msg.Unmarshal(&udr); err != nil {
		h.log.Error("sh: UDR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// Checks of the message itself come before the steps of TS 29.328
	// §6.1.1.1 (our order: they say nothing about the AS or the user).
	//
	// Several Data-References or Service-Indications in one Sh-Pull are the
	// Notif-Eff feature (TS 29.328 §6.1.1.1 step 5, "If both the AS and the
	// HSS support the Notif-Eff feature, the HSS shall include the data
	// pertinent to all the requested Data References, Service Indications"),
	// which this HSS does not advertise; TS 29.229 §7.2: features not
	// indicated "shall not be used to construct that message". No clause
	// gives a code; the TS 29.329 §6.1.1 ABNF allows "*[ Service-Indication ]"
	// and "*{ Data-Reference }". Our choice (operator, Q79):
	// DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with "a copy of the first instance of
	// the offending AVP that exceeded the maximum number of occurrences" (RFC
	// 6733 §7.1.5) in Failed-AVP.
	for _, code := range []uint32{avpDataReference, avpServiceIndication} {
		if extra := secondInstance(msg, code); extra != nil {
			h.log.Warn("sh: UDR repeats an AVP that needs Notif-Eff (DIAMETER_AVP_OCCURS_TOO_MANY_TIMES)",
				zap.Uint32("avp", code), zap.String("origin_host", originHostOf(msg)))
			return failedAVPAnswer(h, msg, udr.SessionID, diam.AVPOccursTooManyTimes, extra), nil
		}
	}

	// TS 29.328 §6.1.1.1: "If repository data is requested,
	// Service-Indication shall be present in the request"; no clause gives
	// the error. Our choice (operator, Q75): DIAMETER_MISSING_AVP, whose
	// Failed-AVP "MUST contain an example of the missing AVP complete with
	// the Vendor-Id if applicable. The value field of the missing AVP should
	// be of correct minimum length and contain zeroes" (RFC 6733 §7.1.5): an
	// empty OctetString. The stored ims_subscriber.sh_profile, and the
	// built profile, are no longer answered to Data-Reference 0.
	serviceIndication, haveSI := firstServiceIndication(msg)
	if int32(udr.DataReference) == DataReferenceRepositoryData && !haveSI {
		h.log.Warn("sh: UDR RepositoryData without Service-Indication (DIAMETER_MISSING_AVP)",
			zap.String("origin_host", originHostOf(msg)))
		example := diam.NewAVP(avpServiceIndication, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(""))
		return failedAVPAnswer(h, msg, udr.SessionID, diam.MissingAVP, example), nil
	}

	// TS 29.328 §6.1.1: "If initial filter criteria are requested, the
	// Server-Name AVP shall contain the SIP URL of the AS that initiates the
	// request"; table 7.6.1 makes the Application Server Name part of the
	// access key of Data-Reference 13. No clause gives the error. Our choice
	// (operator, Q121, as Q75): DIAMETER_MISSING_AVP with an example of the
	// missing AVP in Failed-AVP (RFC 6733 §7.1.5): an empty UTF8String.
	serverName, haveServerName := firstServerName(msg)
	if int32(udr.DataReference) == DataReferenceInitialFilterCriteria && !haveServerName {
		h.log.Warn("sh: UDR InitialFilterCriteria without Server-Name (DIAMETER_MISSING_AVP)",
			zap.String("origin_host", originHostOf(msg)))
		example := diam.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(""))
		return failedAVPAnswer(h, msg, udr.SessionID, diam.MissingAVP, example), nil
	}

	// TS 29.328 §6.1.1.1 step 1, before the user is looked up (step 2):
	// "check that the requested user data is allowed to be read (Sh-Pull) by
	// this AS ... If one or more Data References in the request are not
	// allowed to be read, Experimental-Result shall be set to
	// DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ". The AS Permissions List the
	// HSS keeps (§6.2) allows Sh-Pull of the Data References it serves to the
	// authorized realms (asAuthorized).
	if !h.asAuthorized(msg) {
		h.log.Warn("sh: UDR from a realm not in ShAuthorizedRealms (DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ)",
			zap.String("origin_host", originHostOf(msg)), zap.String("origin_realm", originRealmOf(msg)))
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorUserDataCannotBeRead), nil
	}
	if ref, ok := unreadableDataReference(msg); !ok {
		h.log.Warn("sh: UDR Data-Reference not allowed to be read (DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ)",
			zap.Int32("data_reference", ref), zap.String("origin_host", originHostOf(msg)))
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorUserDataCannotBeRead), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// msg.Unmarshal does not populate vendor-specific grouped AVPs reliably.
	// Extract User-Identity manually via FindAVP.
	identity, byMSISDN, err := h.extractIdentity(msg)
	if err != nil {
		h.log.Warn("sh: UDR invalid MSISDN in User-Identity", zap.Error(err))
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), nil
	}
	if identity == "" {
		h.log.Warn("sh: UDR missing identity")
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), nil
	}

	sub, err := h.lookupIMSSubscriber(ctx, identity)
	if err == repository.ErrNotFound {
		h.log.Warn("sh: UDR unknown identity",
			zap.String("identity", identity),
			zap.Int32("data_reference", int32(udr.DataReference)),
		)
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), nil
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// TS 29.328 §6.1.1.1 step 2a: "Check if the Private Identity (if
	// received) corresponds to IMPU/MSISDN/External Identifier received in
	// User-Identity. If not, Experimental-Result-Code shall be set to
	// DIAMETER_ERROR_IDENTITIES_DONT_MATCH."
	if !privateIdentityMatches(msg, sub) {
		h.log.Warn("sh: UDR User-Name does not belong to the User-Identity (DIAMETER_ERROR_IDENTITIES_DONT_MATCH)",
			zap.String("identity", identity))
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorIdentitiesDontMatch), nil
	}

	// Dispatch on Data-Reference to determine what the AS wants.
	dataRef := int32(udr.DataReference)

	if dataRef == DataReferenceRepositoryData {
		// TS 29.328 §6.1.1.1 step 3 and table 7.6.1: the access key of
		// RepositoryData is "Data Reference + (IMS Public User Identity OR
		// Public Service Identity) + Service Indication"; an MSISDN "does not
		// apply ... as access key": DIAMETER_ERROR_OPERATION_NOT_ALLOWED.
		if byMSISDN {
			h.log.Warn("sh: UDR RepositoryData keyed by MSISDN (DIAMETER_ERROR_OPERATION_NOT_ALLOWED)",
				zap.String("identity", identity))
			return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorOperationNotAllowed), nil
		}
		return h.pullRepositoryData(ctx, msg, udr.SessionID, sub, identity, serviceIndication)
	}

	// TS 29.328 §6.1.1.1 step 3: "If the type of the User Identity ... does
	// not apply according to Table 7.6.1 as access key for the
	// Data-Reference ... Experimental-Result shall be set to
	// DIAMETER_ERROR_OPERATION_NOT_ALLOWED". Table 7.6.1: IMSUserState (11)
	// "IMS Public User Identity"; S-CSCFName (12) and InitialFilterCriteria
	// (13) "IMS Public User Identity OR Public Service Identity": an MSISDN is
	// no access key for them (HSS-29).
	if byMSISDN && (dataRef == DataReferenceIMSUserState || dataRef == DataReferenceSCSCFName || dataRef == DataReferenceInitialFilterCriteria) {
		h.log.Warn("sh: UDR Data-Reference keyed by MSISDN (DIAMETER_ERROR_OPERATION_NOT_ALLOWED)",
			zap.String("identity", identity), zap.Int32("data_reference", dataRef))
		return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorOperationNotAllowed), nil
	}

	// Identity-Set is read only for IMSPublicIdentity: TS 29.328 table
	// 6.1.1.1, "If Data-Reference indicates that IMS Public Identities is
	// the requested data set to be downloaded, this information element
	// should be included".
	identitySet := IdentitySetAll
	if dataRef == DataReferenceIMSPublicIdentity {
		sets := identitySets(msg)
		switch {
		case len(sets) > 1:
			// More than one Identity Set in one Sh-Pull is the Notif-Eff
			// feature (TS 29.328 Annex C.1: "If the AS and the HSS both
			// support the Notif-Eff feature and the AS requires to read more
			// than one Identity Sets"), which this HSS does not advertise.
			// TS 29.229 §7.2: features not indicated in the request's
			// Supported-Features "shall not be used to construct that
			// message", and for a request without Supported-Features the
			// Experimental-Result-Code "shall not be set to
			// DIAMETER_ERROR_FEATURE_UNSUPPORTED" (§7.2.1). No clause gives
			// a code for this case; the TS 29.329 §6.1.1 ABNF allows
			// *[ Identity-Set ]. Our choice (operator, SH-0 / Q79, Q91
			// revised): DIAMETER_AVP_OCCURS_TOO_MANY_TIMES, whose Failed-AVP
			// "MUST ... contain a copy of the first instance of the
			// offending AVP that exceeded the maximum number of occurrences"
			// (RFC 6733 §7.1.5): the second Identity-Set.
			h.log.Warn("sh: UDR with more than one Identity-Set without Notif-Eff (DIAMETER_AVP_OCCURS_TOO_MANY_TIMES)",
				zap.String("identity", identity), zap.Int("identity_sets", len(sets)))
			ans := avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.AVPOccursTooManyTimes)
			ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{sets[1]}})
			return ans, nil
		case len(sets) == 1:
			identitySet = int32(sets[0].Data.(datatype.Enumerated))
		}
		switch identitySet {
		case IdentitySetAll, IdentitySetRegistered:
		case IdentitySetImplicit, IdentitySetAlias:
			// TS 29.328 §7.6.2: for IMPLICIT_IDENTITIES and
			// ALIAS_IDENTITIES "The MSISDN ... within the User-Identity AVP
			// [is] not applicable for this value". Table 7.6.1 makes the
			// Requested Identity Set part of the access key, so §6.1.1.1
			// step 3: DIAMETER_ERROR_OPERATION_NOT_ALLOWED (operator
			// decision, SH-6 Q92).
			if byMSISDN {
				h.log.Warn("sh: UDR Identity-Set not applicable to an MSISDN (DIAMETER_ERROR_OPERATION_NOT_ALLOWED)",
					zap.String("identity", identity), zap.Int32("identity_set", identitySet))
				return avputil.ConstructFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, DiameterErrorOperationNotAllowed), nil
			}
		default:
			// RFC 6733 §7.1.5: DIAMETER_INVALID_AVP_VALUE "MUST include the
			// offending AVPs within a Failed-AVP AVP".
			h.log.Warn("sh: UDR Identity-Set value not defined (DIAMETER_INVALID_AVP_VALUE)",
				zap.String("identity", identity), zap.Int32("identity_set", identitySet))
			ans := avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.InvalidAVPValue)
			ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{sets[0]}})
			return ans, nil
		}
	}

	// The public identities come from the user profile the S-CSCF gets
	// (TS 29.328 §7.6.2), so the iFC profile is read for every
	// Data-Reference. "If the HSS cannot fulfil the received request ...
	// e.g. due to a database error ..., it shall ... set Result-Code to
	// DIAMETER_UNABLE_TO_COMPLY" (TS 29.328 §6.1.1.1).
	var ifc *models.IFCProfile
	if sub.IFCProfileID != nil {
		ifc, err = h.store.GetIFCProfileByID(ctx, *sub.IFCProfileID)
		if err == repository.ErrNotFound {
			ifc, err = nil, nil
		}
		if err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
		}
	}
	identities, err := ims.CxPublicIdentities(sub, ifc, h.mcc, h.mnc)
	if err != nil {
		h.log.Error("sh: UDR cannot read the iFC profile", zap.String("identity", identity), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
	}
	publics := publicIdentitiesFor(sub, identities, identitySet)

	// TS 29.328 §6.1.1.1 step 5: "The HSS shall include the data pertinent
	// to the requested Data Reference in the User-Data AVP", one element of
	// Sh-Data per Data Reference (ShDataType_Rel17.xsd, HSS-29). Without
	// Notif-Eff, "in the case that requested data is not available to the
	// HSS, the HSS shall not include the User-Data AVP in the Sh-Pull
	// Response" (still DIAMETER_SUCCESS): profile "" below.
	var profile string
	switch dataRef {
	case DataReferenceIMSPublicIdentity:
		if len(publics) > 0 {
			profile = ims.ShDataPublicIdentifiers(publics)
		}
	case DataReferenceIMSUserState:
		profile = ims.ShDataIMSUserState(ims.ShIMSUserState(sub))
	case DataReferenceSCSCFName:
		// §7.6.4: "the name of the S-CSCF assigned to the IMS Subscription".
		if sub.SCSCF != nil && *sub.SCSCF != "" {
			profile = ims.ShDataSCSCFName(*sub.SCSCF)
		}
	case DataReferenceInitialFilterCriteria:
		// §6.1.1: "requests for initial filter criteria are limited to those
		// initial filter criteria which are relevant to the requesting AS":
		// those whose ApplicationServer ServerName is the Server-Name of the
		// request, compared as SIP URIs (RFC 3261 §19.1.4; operator, Q122).
		all, err := ims.CxInitialFilterCriteria(sub, ifc, h.mcc, h.mnc)
		if err != nil {
			h.log.Error("sh: UDR cannot read the iFC profile", zap.String("identity", identity), zap.Error(err))
			return avputil.ConstructBaseFailureAnswer(msg, udr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
		}
		var mine []ims.InitialFilterCriteria
		for _, f := range all {
			if ims.SIPURIEqual(f.ServerName, serverName) {
				mine = append(mine, f)
			}
		}
		if len(mine) > 0 {
			profile = ims.ShDataIFCs(mine)
		}
	case DataReferenceMSISDN:
		// §7.6.9: "the MSISDN ... that is associated with the User Identity
		// present in the request".
		profile = ims.ShDataMSISDN(sub.MSISDN)
	}
	if profile == "" {
		h.log.Debug("sh: UDR requested data not available, no User-Data",
			zap.String("identity", identity), zap.Int32("data_reference", dataRef), zap.Int32("identity_set", identitySet))
		return avputil.ConstructSuccessAnswer(msg, udr.SessionID, h.originHost, h.originRealm, AppIDSh), nil
	}

	h.log.Debug("sh: UDR success",
		zap.String("identity", identity),
		zap.Int32("data_reference", dataRef),
	)
	ans := avputil.ConstructSuccessAnswer(msg, udr.SessionID, h.originHost, h.originRealm, AppIDSh)
	ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(profile))
	return ans, nil
}

// identitySets returns the Identity-Set AVPs of the request (TS 29.329
// §6.1.1: "*[ Identity-Set ]").
func identitySets(msg *diam.Message) []*diam.AVP {
	var out []*diam.AVP
	for _, a := range msg.AVP {
		if a.Code != avpIdentitySet || a.VendorID != Vendor3GPP {
			continue
		}
		if _, ok := a.Data.(datatype.Enumerated); ok {
			out = append(out, a)
		}
	}
	return out
}

// publicIdentitiesFor returns the IMS Public Identities for an Identity-Set
// (TS 29.328 §7.6.2); each value returns only "non-barred" identities.
//
//   - ALL_IDENTITIES (also when Identity-Set is absent): the identities of
//     the IMS subscription. One subscriber row is one Private Identity here.
//   - IMPLICIT_IDENTITIES: "the same implicit registration set"; the whole
//     profile is registered together (one ServiceProfile per subscriber).
//   - ALIAS_IDENTITIES: "the same Alias Public User Identity Set". Without
//     the Cx AliasInd feature (not supported, HSS-24), TS 29.228 Annex B.2.1:
//     "all Public User Identities within an IMS subscription that are within
//     the same implicit registration set and share their service profile
//     shall be regarded aliases of each other" (operator decision, SH-6 Q86).
//   - REGISTERED_IDENTITIES: the identities "whose state is registered":
//     all when the subscriber is registered, none otherwise.
func publicIdentitiesFor(sub *models.IMSSubscriber, identities []ims.PublicIdentity, set int32) []string {
	if set == IdentitySetRegistered && sub.RegState() != models.IMSRegStateRegistered {
		return nil
	}
	return ims.NonBarred(identities)
}

// decodeMSISDN decodes a User-Identity MSISDN. TS 29.329 §6.3.2 defines it as
// bare TBCD digits, decoded strictly so that invalid nibbles or misplaced
// filler are rejected rather than looked up.
//
// With sh.msisdn_encoding: legacy_prefixed it first tries the non-standard
// length | NOA | TBCD form sent by older vectorcore-smsc releases. That form is
// only accepted when the length octet matches exactly and the NOA octet has
// its extension bit set; anything else is decoded as bare TBCD. The match is
// only ambiguous for a full-length (8-octet) bare number starting "70" whose
// fourth digit is 8 or 9, which is why the mode is opt-in.
func (h *Handlers) decodeMSISDN(b []byte) (string, error) {
	if h.legacyPrefixedMSISDN && len(b) >= 3 && int(b[0]) == len(b)-1 && b[1]&0x80 != 0 {
		if digits, err := tbcd.DecodeMSISDN(b[2:]); err == nil {
			return digits, nil
		}
	}
	return tbcd.DecodeMSISDN(b)
}

// readableDataReferences are the Data References this HSS serves by
// Sh-Pull: its AS Permissions List (TS 29.328 §6.2), the same for every AS.
var readableDataReferences = map[int32]bool{
	DataReferenceRepositoryData:        true,
	DataReferenceIMSPublicIdentity:     true,
	DataReferenceIMSUserState:          true,
	DataReferenceSCSCFName:             true,
	DataReferenceInitialFilterCriteria: true,
	DataReferenceMSISDN:                true,
	// Not LocationInformation (14) and UserState (15): the HSS does not
	// build them (they need Requested-Domain and the serving nodes,
	// §7.6.6, §7.6.7), so they are not in the permissions list; "It is a
	// matter of operator policy to further restrict the AS permission
	// rights defined in table 7.6.1" (§7.6; operator, Q123: later item).
}

// unreadableDataReference checks every Data-Reference AVP in the request
// (more than one with Update-Eff-Enhance, TS 29.329 §6.1.1) and returns the
// first one not allowed to be read, with false.
func unreadableDataReference(msg *diam.Message) (int32, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpDataReference || a.VendorID != Vendor3GPP {
			continue
		}
		v, ok := a.Data.(datatype.Enumerated)
		if !ok || !readableDataReferences[int32(v)] {
			return int32(v), false
		}
	}
	return 0, true
}

// secondInstance returns the second AVP of a 3GPP code in the request, or nil.
func secondInstance(msg *diam.Message, code uint32) *diam.AVP {
	seen := false
	for _, a := range msg.AVP {
		if a.Code != code || a.VendorID != Vendor3GPP {
			continue
		}
		if seen {
			return a
		}
		seen = true
	}
	return nil
}

// firstServiceIndication returns the Service-Indication of the request
// (TS 29.329 §6.3.5, OctetString), if there is one.
func firstServiceIndication(msg *diam.Message) (string, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpServiceIndication || a.VendorID != Vendor3GPP {
			continue
		}
		if o, ok := a.Data.(datatype.OctetString); ok {
			return string(o), true
		}
	}
	return "", false
}

// firstServerName returns the Server-Name AVP of the request (TS 29.329
// §6.1.1: "[ Server-Name ]").
func firstServerName(msg *diam.Message) (string, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpServerName || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.UTF8String); ok {
			return string(v), true
		}
	}
	return "", false
}

// failedAVPAnswer is a base-protocol error answer (Result-Code) with one AVP
// in Failed-AVP (RFC 6733 §7.5).
func failedAVPAnswer(h *Handlers, msg *diam.Message, sessionID datatype.UTF8String, code uint32, failed *diam.AVP) *diam.Message {
	ans := avputil.ConstructBaseFailureAnswer(msg, sessionID, h.originHost, h.originRealm, code)
	ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{failed}})
	return ans
}

// privateIdentityMatches is the check of TS 29.328 §6.1.1.1 step 2a. One IMS
// subscriber record is one Private Identity, "<IMSI>@<ims domain>"
// (TS 23.003 §13.3; the identity Cx sends, ims.BuildCxUserData), matched by
// its IMSI as Cx UAR does (TS 29.228 §6.1.1.1 step 3). No User-Name: nothing
// to check ("if received").
func privateIdentityMatches(msg *diam.Message, sub *models.IMSSubscriber) bool {
	a, err := msg.FindAVP(avp.UserName, 0)
	if err != nil || a == nil {
		return true
	}
	name, ok := a.Data.(datatype.UTF8String)
	if !ok {
		return false
	}
	imsi := string(name)
	if at := strings.IndexByte(imsi, '@'); at >= 0 {
		imsi = imsi[:at]
	}
	return sub.IMSI != nil && *sub.IMSI != "" && *sub.IMSI == imsi
}

func originHostOf(msg *diam.Message) string {
	if a, err := msg.FindAVP(avp.OriginHost, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.DiameterIdentity); ok {
			return string(v)
		}
	}
	return ""
}
