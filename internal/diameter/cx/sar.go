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
	return h.storeSCSCF(ctx, msisdn, a, &state, nil, now)
}

// storeSCSCF stores the S-CSCF assignment (a nil name clears it), and the Cx
// registration state and authentication pending flag when not nil, and
// replicates them to GeoRed peers.
func (h *Handlers) storeSCSCF(ctx context.Context, msisdn string, a scscfAssignment, state *int, authPending *bool, now time.Time) error {
	if a.name == nil {
		a = scscfAssignment{}
	}
	upd := &repository.IMSSCSCFUpdate{SCSCF: a.name, Realm: a.realm, Peer: a.peer, PrivateID: a.privateID, Timestamp: &now,
		RegState: state, AuthPending: authPending}
	if err := h.store.UpdateIMSSCSCF(ctx, msisdn, upd); err != nil {
		return err
	}
	h.pub.PublishIMSSCSCF(geored.PayloadIMSSCSCF{MSISDN: msisdn, SCSCF: upd.SCSCF, Realm: upd.Realm, Peer: upd.Peer,
		PrivateID: upd.PrivateID, Timestamp: &now, RegState: state, AuthPending: authPending})
	return nil
}

// clearAuthPending clears the authentication pending flag, keeping the
// assignment and registration state, if it is set.
func (h *Handlers) clearAuthPending(ctx context.Context, sub *models.IMSSubscriber, now time.Time) error {
	if !authPending(sub) {
		return nil
	}
	f := false
	return h.storeSCSCF(ctx, sub.MSISDN, storedAssignment(sub), nil, &f, now)
}

// stateOf returns a pointer to the registration state s.
func stateOf(s int) *int { return &s }

func authPending(sub *models.IMSSubscriber) bool {
	return sub.SCSCFAuthPending != nil && *sub.SCSCFAuthPending
}

func (h *Handlers) SAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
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
	// one Private User Identity" always applies. IMS Restoration Procedures
	// (S-CSCF reassignment pending flag, S-CSCF Restoration Information) are
	// not supported yet, so the reassignment pending flag is never set.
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
			addSupportedFeatures(ans)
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
	if stored != "" && stored != requesting && !(satType == SATUnregisteredUser && restoration) {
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
		addSupportedFeatures(ans)
		return ans, nil
	}

	switch satType {
	case SATRegistration, SATReRegistration:
		// "...the HSS shall set the registration state of the Public User
		// Identity as registered (if not already registered) ... If the
		// Public User Identity's authentication pending flag which is
		// specific for the Private User Identity is set, the HSS shall clear
		// it."
		cleared := false
		if err := h.storeSCSCF(ctx, sub.MSISDN, assignmentFromSAR(&sar), stateOf(models.IMSRegStateRegistered), &cleared, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATUnregisteredUser:
		// "...the HSS shall store the S-CSCF name." Not Registered or
		// Unregistered: "set or keep the registration state ... as
		// unregistered". Registered with IMS restoration procedures not
		// supported: "set the registration state ... as unregistered".
		if err := h.setSCSCF(ctx, sub.MSISDN, assignmentFromSAR(&sar), models.IMSRegStateUnregistered, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATTimeoutDeregistration, SATUserDeregistration, SATDeregistrationTooMuchData, SATAdministrativeDeregistration:
		// Registered (one Private Identity) or Unregistered: "set the
		// registration state ... to Not Registered and clear the S-CSCF name".
		if err := h.setSCSCF(ctx, sub.MSISDN, scscfAssignment{}, models.IMSRegStateNotRegistered, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATTimeoutDeregistrationStoreServerName, SATUserDeregistrationStoreServerName:
		// "the HSS decides whether to keep the S-CSCF name ... stored or
		// not". This HSS keeps it: DIAMETER_SUCCESS, and with one Private
		// Identity registered "set the registration state ... to
		// Unregistered".
		if stored != "" {
			if err := h.setSCSCF(ctx, sub.MSISDN, storedAssignment(sub), models.IMSRegStateUnregistered, now); err != nil {
				return h.unableToComply(msg, sar.SessionID), err
			}
		}
	case SATAuthenticationFailure, SATAuthenticationTimeout:
		// "the HSS shall keep the registration state ... and only if the
		// registration state ... is Not Registered, the HSS shall clear the
		// S-CSCF name ... If the Public User Identity's authentication
		// pending flag which is specific for the Private User Identity is
		// set, the HSS shall clear it."
		if state == models.IMSRegStateNotRegistered && stored != "" {
			cleared := false
			if err := h.storeSCSCF(ctx, sub.MSISDN, scscfAssignment{}, stateOf(models.IMSRegStateNotRegistered), &cleared, now); err != nil {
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

	// Build user profile data.
	var ifc *models.IFCProfile
	if sub.IFCProfileID != nil {
		ifc, _ = h.store.GetIFCProfileByID(ctx, *sub.IFCProfileID)
	}
	profile := ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc)

	h.log.Debug("cx: SAR success", zap.String("user", identity), zap.Int("sat", satType))
	ans := buildCxAnswer(msg, sar.SessionID, h.originHost, h.originRealm)
	if string(sar.UserName) != "" {
		ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(sar.UserName))
	}
	ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(profile))
	ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	addSupportedFeatures(ans)
	return ans, nil
}
