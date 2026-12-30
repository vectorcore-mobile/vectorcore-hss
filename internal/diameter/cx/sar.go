package cx

import (
	"context"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// scscfAssignment is what the HSS keeps about the assigned S-CSCF. A nil
// name clears every field.
type scscfAssignment struct {
	name      *string // Server-Name of the SAR
	peer      *string // Origin-Host of the SAR: Destination-Host of RTR/PPR
	realm     *string // Origin-Realm of the SAR: Destination-Realm of RTR/PPR
	privateID *string // User-Name of the SAR: User-Name of RTR/PPR
}

// assignmentFromSAR is the S-CSCF assignment a SAR stores. TS 29.228 tables
// 6.1.3.1 and 6.2.2.1: RTR/PPR go to "the S-CSCF which originated the last
// update of the name ... the same as the Origin-Host AVP in the message sent
// from the S-CSCF", with "a Private Identity that is known to the S-CSCF
// based on an earlier SAR/SAA procedure".
func assignmentFromSAR(sar *SAR) scscfAssignment {
	name, peer, realm, priv := string(sar.ServerName), string(sar.OriginHost), string(sar.OriginRealm), string(sar.UserName)
	return scscfAssignment{name: &name, peer: &peer, realm: &realm, privateID: &priv}
}

// storedAssignment is the assignment held for the subscriber.
func storedAssignment(sub *models.IMSSubscriber) scscfAssignment {
	return scscfAssignment{name: sub.SCSCF, peer: sub.SCSCFPeer, realm: sub.SCSCFRealm, privateID: sub.SCSCFPrivateID}
}

// setSCSCF stores the S-CSCF assignment (a nil name clears it) and the Cx
// registration state, and replicates both to GeoRed peers. The
// authentication pending flag is left as it is.
func (h *Handlers) setSCSCF(ctx context.Context, msisdn string, a scscfAssignment, state int, now time.Time) error {
	return h.storeSCSCF(ctx, msisdn, a, scscfChange{state: &state}, now)
}

// scscfChange is what a store writes besides the assignment; a nil field is
// left unchanged.
type scscfChange struct {
	state           *int    // Cx registration state (models.IMSRegState*)
	authPending     *bool   // authentication pending flag (TS 29.228 §3)
	reassignPending *bool   // S-CSCF reassignment pending flag (TS 29.228 §3)
	restorationInfo *[]byte // S-CSCF Restoration Information; empty clears it
}

// storeSCSCF stores the S-CSCF assignment (a nil name clears it) and c, and
// replicates them to GeoRed peers.
//
// Clearing the name also clears the S-CSCF reassignment pending flag and the
// S-CSCF Restoration Information. The flag says "the subscription may be
// reassigned to a new S-CSCF (i.e. the current S-CSCF is not responding)"
// (TS 29.228 §3): with no S-CSCF assigned there is none to reassign, and a
// flag left set would let an S-CSCF take over a later assignment that no
// I-CSCF asked to move (operator decision 2026-12-14). Restoration
// Information is "information for the S-CSCF to handle traffic for a
// registered user" (§7.21), and every clause that clears the name of a
// registered identity clears it too (§6.1.2.1, de-registration).
func (h *Handlers) storeSCSCF(ctx context.Context, msisdn string, a scscfAssignment, c scscfChange, now time.Time) error {
	if a.name == nil {
		a = scscfAssignment{}
		f, none := false, []byte{}
		c.reassignPending, c.restorationInfo = &f, &none
	}
	upd := &repository.IMSSCSCFUpdate{SCSCF: a.name, Realm: a.realm, Peer: a.peer, PrivateID: a.privateID, Timestamp: &now,
		RegState: c.state, AuthPending: c.authPending, ReassignPending: c.reassignPending, RestorationInfo: c.restorationInfo}
	if err := h.store.UpdateIMSSCSCF(ctx, msisdn, upd); err != nil {
		return err
	}
	h.pub.PublishIMSSCSCF(geored.PayloadIMSSCSCF{MSISDN: msisdn, SCSCF: upd.SCSCF, Realm: upd.Realm, Peer: upd.Peer,
		PrivateID: upd.PrivateID, Timestamp: &now, RegState: c.state, AuthPending: c.authPending,
		ReassignPending: c.reassignPending, RestorationInfo: c.restorationInfo})
	return nil
}

// clearAuthPending clears the authentication pending flag, keeping the
// assignment and registration state, if it is set.
func (h *Handlers) clearAuthPending(ctx context.Context, sub *models.IMSSubscriber, now time.Time) error {
	if !authPending(sub) {
		return nil
	}
	f := false
	return h.storeSCSCF(ctx, sub.MSISDN, storedAssignment(sub), scscfChange{authPending: &f}, now)
}

// stateOf returns a pointer to the registration state s.
func stateOf(s int) *int { return &s }

func boolp(b bool) *bool { return &b }

func authPending(sub *models.IMSSubscriber) bool {
	return sub.SCSCFAuthPending != nil && *sub.SCSCFAuthPending
}

func reassignPending(sub *models.IMSSubscriber) bool {
	return sub.SCSCFReassignPending != nil && *sub.SCSCFReassignPending
}

func (h *Handlers) sar(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var sar SAR
	if err := msg.Unmarshal(&sar); err != nil {
		h.log.Error("cx: SAR unmarshal failed", zap.Error(err))
		return h.unableToComply(msg, ""), err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Normalize and try lookup by UserName (IMSI) first, then PublicIdentity (MSISDN).
	imsi := normalizeIMSI(string(sar.UserName))
	msisdn := normalizeMSISDN(string(sar.PublicIdentity))
	sub, err := h.store.GetIMSSubscriberByIMSI(ctx, imsi)
	identity := imsi
	if err == repository.ErrNotFound {
		identity = msisdn
		sub, err = h.store.GetIMSSubscriberByMSISDN(ctx, msisdn)
	}
	if err == repository.ErrNotFound {
		h.log.Warn("cx: SAR unknown subscriber", zap.String("user", string(sar.UserName)))
		return avputil.ConstructFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), err
	}
	if err != nil {
		return h.unableToComply(msg, sar.SessionID), err
	}

	satType := int(sar.ServerAssignmentType)
	now := time.Now()

	// Registration state handling: TS 29.228 §6.1.2.1 step 5. Each
	// subscriber record holds one Private Identity, so "registered with only
	// one Private User Identity" always applies, and Associated-Registered-
	// Identities ("other Private Identities ... being registered") is never
	// sent. IMS Restoration Procedures are supported (TS 23.380 §4): the
	// S-CSCF reassignment pending flag and S-CSCF Restoration Information.
	stored := ""
	if sub.SCSCF != nil {
		stored = *sub.SCSCF
	}
	state := sub.RegState()
	requesting := string(sar.ServerName)

	// HSS-based P-CSCF restoration: TS 29.228 §6.1.2.1 defines the
	// P-CSCF-Restoration-Indication (SAR-Flags bit 0, TS 29.229 §6.3.63) for
	// UNREGISTERED_USER and ADMINISTRATIVE_DEREGISTRATION. "the HSS ... shall
	// check whether at least one of the serving node(s) for corresponding
	// user support this feature. If none of the serving nodes support the
	// feature, the HSS shall stop processing this request and the
	// Result-Code shall be set to DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED."
	restoration := sarRestoration(msg) && (satType == SATUnregisteredUser || satType == SATAdministrativeDeregistration)
	restorationIMSI := ""
	if sub.IMSI != nil {
		restorationIMSI = *sub.IMSI
	}
	if restoration {
		ok, err := h.restorationSupported(ctx, restorationIMSI)
		if err != nil && err != repository.ErrNotFound {
			return h.unableToComply(msg, sar.SessionID), err
		}
		if !ok {
			h.log.Warn("cx: SAR P-CSCF restoration: no serving node supports it",
				zap.String("user", identity), zap.String("imsi", restorationIMSI), zap.Int("sat", satType))
			ans := buildCxAnswer(msg, sar.SessionID, h.originHost, h.originRealm)
			ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterErrorServingNodeFeatureUnsupported)),
			}})
			return ans, nil
		}
	}

	// Error in S-CSCF name, TS 29.228 §8.1.2 (§6.1.2.1 refers its "error
	// situations: reception of an S-CSCF name different from the one stored
	// in the HSS" there): "If the S-CSCF name sent in the
	// Server-Assignment-Request command and the previously assigned S-CSCF
	// name stored in the HSS are different and the S-CSCF reassignment
	// pending flag is not set, then the HSS shall not overwrite the S-CSCF
	// name. If the Server Assignment Type indicates NO_ASSIGNMENT, the HSS
	// shall send a response to the S-CSCF with Result-Code value set to
	// DIAMETER_UNABLE_TO_COMPLY. For all other Server Assignment Types, the
	// HSS shall send a response to the S-CSCF with Experimental-Result-Code
	// value set to DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED." §6.1.2.1
	// step 5 adds, for REGISTRATION, RE_REGISTRATION and UNREGISTERED_USER,
	// that "the HSS shall include the name of the previously assigned S-CSCF
	// in the response message". The one exception: UNREGISTERED_USER with a
	// P-CSCF-Restoration-Indication, where the check applies only "if ... a
	// P-CSCF-Restoration-Indication is not included in SAR-Flags AVP"; there
	// processing goes on and the requesting S-CSCF's name is stored.
	//
	// With the flag set (TS 29.228 §8.1.2): "the HSS shall allow overwriting
	// of the S-CSCF name and proceed with the processing of the SAR command
	// as defined in clause 6.1.2", where REGISTRATION, RE_REGISTRATION and
	// UNREGISTERED_USER "overwrite the S-CSCF name and ... reset the S-CSCF
	// reassignment pending flag".
	mismatch := stored != "" && stored != requesting
	overwrite := mismatch && reassignPending(sub)
	if mismatch && !overwrite && !(satType == SATUnregisteredUser && restoration) {
		h.log.Warn("cx: SAR from an S-CSCF other than the assigned one",
			zap.String("user", identity), zap.String("assigned", stored), zap.String("requesting", requesting),
			zap.Int("sat", satType))
		ans := buildCxAnswer(msg, sar.SessionID, h.originHost, h.originRealm)
		if satType == SATNoAssignment {
			ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.UnableToComply))
		} else {
			ans.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(stored))
			ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterErrorIdentityAlreadyRegistered)),
			}})
		}
		return ans, nil
	}

	// S-CSCF Restoration Information received (TS 29.228 table 6.1.2.1:
	// sent with REGISTRATION or RE_REGISTRATION "if ... any of the related
	// restoration information changed"), and the stored one.
	received, err := restorationInfoOf(msg)
	if err != nil {
		h.log.Error("cx: SAR S-CSCF Restoration Information unusable", zap.String("user", identity), zap.Error(err))
		return h.unableToComply(msg, sar.SessionID), err
	}
	// The stored information, as far as this S-CSCF may see it: TS 29.229
	// table 7.1.1, IMSRestorationInd: "If the S-CSCF does not support this
	// feature, the HSS shall not send the IMS Restoration Information to the
	// S-CSCF." For such an S-CSCF none is stored.
	storedInfo := sub.SCSCFRestorationInfo
	if avputil.OfferedFeatureList(msg, featureListID1)&featureIMSRestoration == 0 {
		storedInfo = nil
	}
	answerInfo := storedInfo // sent back, where the SAA carries it
	sendInfo := false
	inAssignmentType := false // DIAMETER_ERROR_IN_ASSIGNMENT_TYPE with the profile and the information

	// assignment is the SAR's assignment, and reset the flag when it
	// overwrites another S-CSCF's name.
	assignment := assignmentFromSAR(&sar)
	change := func(state int) scscfChange {
		c := scscfChange{state: &state}
		if overwrite {
			c.reassignPending = boolp(false)
		}
		return c
	}

	switch satType {
	case SATRegistration, SATReRegistration:
		// "If it is REGISTRATION and the HSS implements IMS Restoration
		// procedures, if multiple registration indication is included in the
		// request and the Public User Identity is stored as registered in the
		// HSS, and there is restoration information related to the Private
		// User Identity, the HSS shall not overwrite the stored S-CSCF
		// Restoration Information, instead, it shall send the stored S-CSCF
		// restoration information together with the user profile in the SAA
		// ... The Experimental-Result-Code shall be set to
		// DIAMETER_ERROR_IN_ASSIGNMENT_TYPE." The row's information is that
		// of its one Private Identity. Nothing is stored: the S-CSCF follows
		// with a RE_REGISTRATION (TS 23.380 §4.2.3).
		if satType == SATRegistration && multipleRegistration(msg) && state == models.IMSRegStateRegistered &&
			len(storedInfo) > 0 {
			sendInfo, inAssignmentType = true, true
			break
		}
		// "...the HSS shall set the registration state of the Public User
		// Identity as registered (if not already registered) ... If the
		// Public User Identity's authentication pending flag which is
		// specific for the Private User Identity is set, the HSS shall clear
		// it." Restoration Information: "Otherwise, the HSS shall store the
		// received S-CSCF restoration information" (REGISTRATION), "if it is
		// RE_REGISTRATION, the HSS shall store this information"; each time
		// it overwrites the previous one (TS 23.380 §4.6.3). Not sent:
		// unchanged.
		c := change(models.IMSRegStateRegistered)
		c.authPending = boolp(false)
		if received != nil {
			c.restorationInfo = &received
		}
		if err := h.storeSCSCF(ctx, sub.MSISDN, assignment, c, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATUnregisteredUser:
		// "...the HSS shall store the S-CSCF name", then by registration
		// state. The information, where stored, goes in the SAA (table
		// 6.1.2.2: "shall be present if it was stored by the S-CSCF in the
		// HSS and Server-Assignment-Type is either UNREGISTERED_USER or
		// NO_ASSIGNMENT").
		c := change(models.IMSRegStateUnregistered)
		sendInfo = true
		switch {
		case state == models.IMSRegStateRegistered && restoration:
			// "If the registration state of the Public Identity is Registered
			// and IMS Restoration Procedures are supported and a
			// P-CSCF-Restoration-Indication is included in SAR-Flags AVP, the
			// HSS shall set the registration state of the Public identity as
			// Unregistered and clear any S-CSCF Restoration Information".
			none := []byte{}
			c.restorationInfo, answerInfo, sendInfo = &none, nil, false
		case state == models.IMSRegStateRegistered && len(storedInfo) > 0:
			// Registered, IMS Restoration Procedures supported, no P-CSCF
			// restoration: "the HSS shall include in the response all S-CSCF
			// Restoration Information related with the Public User Identity
			// ... The Experimental-Result-Code shall be set to
			// DIAMETER_ERROR_IN_ASSIGNMENT_TYPE." The state stays Registered.
			c = change(models.IMSRegStateRegistered)
			inAssignmentType = true
		case state == models.IMSRegStateRegistered:
			// Registered with no S-CSCF Restoration Information stored. TS
			// 29.228 §6.1.2.1 asks for DIAMETER_ERROR_IN_ASSIGNMENT_TYPE here
			// too; TS 23.380 §4.5.2 gives the case its own
			// answer: "if the Public User Identity is stored as registered in
			// the HSS, and there is no S-CSCF restoration information related
			// to the Public User Identity stored in the HSS, the HSS shall
			// send the user profile in the SAA and set the registration state
			// for the Public Identity to unregistered. The result code shall
			// be set to DIAMETER_SUCCESS." TS 23.380 is followed (operator
			// decision 2026-12-14): S-CSCFs that store no restoration
			// information (Kamailio IMS, vectorcore-IMS) treat any
			// Experimental-Result as a failed SAR.
		}
		if err := h.storeSCSCF(ctx, sub.MSISDN, assignment, c, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATTimeoutDeregistration, SATUserDeregistration, SATDeregistrationTooMuchData, SATAdministrativeDeregistration:
		// Registered (one Private Identity) or Unregistered: "set the
		// registration state ... to Not Registered and clear the S-CSCF name
		// and any S-CSCF Restoration Information" (storeSCSCF clears it with
		// the name).
		if err := h.setSCSCF(ctx, sub.MSISDN, scscfAssignment{}, models.IMSRegStateNotRegistered, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATTimeoutDeregistrationStoreServerName, SATUserDeregistrationStoreServerName:
		// "the HSS decides whether to keep the S-CSCF name ... stored or
		// not". This HSS keeps it: DIAMETER_SUCCESS, and with one Private
		// Identity registered "set the registration state ... to
		// Unregistered and clear any S-CSCF Restoration Information".
		if stored != "" {
			none := []byte{}
			c := scscfChange{state: stateOf(models.IMSRegStateUnregistered), restorationInfo: &none}
			if err := h.storeSCSCF(ctx, sub.MSISDN, storedAssignment(sub), c, now); err != nil {
				return h.unableToComply(msg, sar.SessionID), err
			}
		}
	case SATNoAssignment:
		// "...download the relevant user information ... If relevant S-CSCF
		// Restoration Information is stored in the HSS and IMS Restoration
		// Procedures are supported, it shall be added to the answer message."
		sendInfo = true
	case SATAuthenticationFailure, SATAuthenticationTimeout:
		// "the HSS shall keep the registration state ... and only if the
		// registration state ... is Not Registered, the HSS shall clear the
		// S-CSCF name ... If the Public User Identity's authentication
		// pending flag which is specific for the Private User Identity is
		// set, the HSS shall clear it."
		if state == models.IMSRegStateNotRegistered && stored != "" {
			c := scscfChange{state: stateOf(models.IMSRegStateNotRegistered), authPending: boolp(false)}
			if err := h.storeSCSCF(ctx, sub.MSISDN, scscfAssignment{}, c, now); err != nil {
				return h.unableToComply(msg, sar.SessionID), err
			}
		} else if err := h.clearAuthPending(ctx, sub, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	}

	if restoration {
		// TS 29.228 §6.1.2.1: "the HSS ... shall send a P-CSCF restoration
		// indication to the serving nodes where the IMSI associated to the
		// received Private Identity is registered, i.e. SGSN and/or MME,
		// using S6a/S6d IDR/IDA ... The Result-Code shall be set to
		// DIAMETER_SUCCESS." TS 23.380 §5.4.2.1 step 5: the SAA does not wait
		// for the IDA.
		h.restorer.RequestPCSCFRestoration(restorationIMSI)
	}

	ans := buildCxAnswer(msg, sar.SessionID, h.originHost, h.originRealm)
	if string(sar.UserName) != "" {
		ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(sar.UserName))
	}
	if sendsUserData(satType, restoration) {
		var ifc *models.IFCProfile
		if sub.IFCProfileID != nil {
			ifc, _ = h.store.GetIFCProfileByID(ctx, *sub.IFCProfileID)
		}
		ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc)))
	}
	if sendInfo && len(answerInfo) > 0 {
		info, err := diam.DecodeAVP(answerInfo, AppIDCx, msg.Dictionary())
		if err != nil {
			h.log.Error("cx: stored S-CSCF Restoration Information unusable", zap.String("user", identity), zap.Error(err))
			return h.unableToComply(msg, sar.SessionID), err
		}
		ans.AddAVP(info)
	}
	if inAssignmentType {
		h.log.Info("cx: SAR answered with S-CSCF Restoration Information (DIAMETER_ERROR_IN_ASSIGNMENT_TYPE)",
			zap.String("user", identity), zap.Int("sat", satType))
		ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
			diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterErrorInAssignmentType)),
		}})
	} else {
		h.log.Debug("cx: SAR success", zap.String("user", identity), zap.Int("sat", satType))
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	}
	return ans, nil
}

// sendsUserData reports whether the SAA of a SAR that succeeds carries the user
// profile. TS 29.228 table 6.1.2.2: "It shall be present when
// Server-Assignment-Type in the request is equal to NO_ASSIGNMENT,
// REGISTRATION, RE_REGISTRATION or UNREGISTERED_USER according to the rules
// defined in clause 6.6"; for the other types §6.1.2.1 downloads nothing. For
// UNREGISTERED_USER §6.1.2.1 has "if a P-CSCF-Restoration-Indication is not
// included in SAR-Flags AVP download the relevant user information".
//
// The profile is also sent for USER_DATA_ALREADY_AVAILABLE: "The HSS may
// override" that value (§6.6).
func sendsUserData(satType int, restoration bool) bool {
	switch satType {
	case SATNoAssignment, SATRegistration, SATReRegistration:
		return true
	case SATUnregisteredUser:
		return !restoration
	}
	return false
}

// restorationInfoOf returns the SCSCF-Restoration-Info AVP of a SAR, encoded
// as received, or nil.
func restorationInfoOf(msg *diam.Message) ([]byte, error) {
	a, err := msg.FindAVP(avpSCSCFRestorationInfo, Vendor3GPP)
	if err != nil || a == nil {
		return nil, nil
	}
	return a.Serialize()
}

// multipleRegistration reports Multiple-Registration-Indication
// MULTIPLE_REGISTRATION (TS 29.229 §6.3.51).
func multipleRegistration(msg *diam.Message) bool {
	a, err := msg.FindAVP(avpMultipleRegistrationIndication, Vendor3GPP)
	if err != nil || a == nil {
		return false
	}
	v, ok := a.Data.(datatype.Enumerated)
	return ok && v == 1
}
