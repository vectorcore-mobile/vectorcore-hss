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

func (h *Handlers) UDR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var udr UDR
	if err := msg.Unmarshal(&udr); err != nil {
		h.log.Error("sh: UDR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// TS 29.328 §6.1.1.1 step 1, before the user is looked up (step 2):
	// "If one or more Data References in the request are not allowed to be
	// read, Experimental-Result shall be set to
	// DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ". The AS Permissions List the
	// HSS keeps (§6.2) allows Sh-Pull of the Data References it serves.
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

	// Dispatch on Data-Reference to determine what the AS wants.
	dataRef := int32(udr.DataReference)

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

	switch dataRef {
	case DataReferenceRepositoryData:
		// If the AS previously stored an opaque blob via UDU, return it directly.
		// Otherwise fall through and return the dynamically built IMS profile —
		// the HSS knows the SCSCF, IMPU, and IMPI from Cx/Rx and should serve them.
		if sub.ShProfile != nil && *sub.ShProfile != "" {
			h.log.Debug("sh: UDR RepositoryData (stored blob)", zap.String("identity", identity))
			ans := avputil.ConstructSuccessAnswer(msg, udr.SessionID, h.originHost, h.originRealm, AppIDSh)
			ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(*sub.ShProfile))
			return ans, nil
		}
		// No AS-stored blob — fall through to build profile from HSS data.

	case DataReferenceIMSPublicIdentity,
		DataReferenceIMSUserState,
		DataReferenceSCSCFName,
		DataReferenceInitialFilterCriteria,
		DataReferenceLocationInformation,
		DataReferenceUserState,
		DataReferenceMSISDN:
		// IMS profile data — fall through to build the Sh User-Data XML.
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

	// TS 29.328 §6.1.1.1 step 5: without Notif-Eff, "in the case that
	// requested data is not available to the HSS, the HSS shall not include
	// the User-Data AVP in the Sh-Pull Response" (still DIAMETER_SUCCESS).
	if dataRef == DataReferenceIMSPublicIdentity && len(publics) == 0 {
		h.log.Debug("sh: UDR no IMS Public Identities for the Identity-Set",
			zap.String("identity", identity), zap.Int32("identity_set", identitySet))
		return avputil.ConstructSuccessAnswer(msg, udr.SessionID, h.originHost, h.originRealm, AppIDSh), nil
	}

	// IFC is only returned when explicitly requested (Data-Reference=13).
	// For all other references (including RepositoryData=0) it must be omitted
	// per 3GPP TS 29.328 §6.1.2 — data reference types are mutually exclusive.
	embed := ifc
	if dataRef != DataReferenceInitialFilterCriteria {
		embed = nil
	}
	profile := ims.BuildShUserData(sub, embed, publics, identities, h.mcc, h.mnc)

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
	DataReferenceLocationInformation:   true,
	DataReferenceUserState:             true,
	DataReferenceMSISDN:                true,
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

func originHostOf(msg *diam.Message) string {
	if a, err := msg.FindAVP(avp.OriginHost, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.DiameterIdentity); ok {
			return string(v)
		}
	}
	return ""
}
