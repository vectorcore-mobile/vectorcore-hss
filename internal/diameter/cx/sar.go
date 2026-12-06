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
// registration state, and replicates both to GeoRed peers.
func (h *Handlers) setSCSCF(ctx context.Context, msisdn string, a scscfAssignment, state int, now time.Time) error {
	if a.name == nil {
		a = scscfAssignment{}
	}
	upd := &repository.IMSSCSCFUpdate{SCSCF: a.name, Realm: a.realm, Peer: a.peer, PrivateID: a.privateID, Timestamp: &now, RegState: &state}
	if err := h.store.UpdateIMSSCSCF(ctx, msisdn, upd); err != nil {
		return err
	}
	h.pub.PublishIMSSCSCF(geored.PayloadIMSSCSCF{MSISDN: msisdn, SCSCF: upd.SCSCF, Realm: upd.Realm, Peer: upd.Peer,
		PrivateID: upd.PrivateID, Timestamp: &now, RegState: &state})
	return nil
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
	// not supported.
	stored := ""
	if sub.SCSCF != nil {
		stored = *sub.SCSCF
	}
	state := sub.RegState()
	requesting := string(sar.ServerName)

	switch satType {
	case SATRegistration, SATReRegistration:
		if err := h.setSCSCF(ctx, sub.MSISDN, assignmentFromSAR(&sar), models.IMSRegStateRegistered, now); err != nil {
			return h.unableToComply(msg, sar.SessionID), err
		}
	case SATUnregisteredUser:
		// "If there is already an S-CSCF assigned to the user and the
		// requesting S-CSCF is not the same as the previously assigned
		// S-CSCF, and IMS restoration procedures are not supported ... the
		// HSS shall include the name of the previously assigned S-CSCF in
		// the response message and the Experimental-Result-Code shall be set
		// to DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED."
		if stored != "" && stored != requesting {
			h.log.Warn("cx: SAR UNREGISTERED_USER from another S-CSCF",
				zap.String("user", identity), zap.String("assigned", stored), zap.String("requesting", requesting))
			ans := buildCxAnswer(msg, sar.SessionID, h.originHost, h.originRealm)
			ans.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(stored))
			ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterErrorIdentityAlreadyRegistered)),
			}})
			return ans, nil
		}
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
		// S-CSCF name".
		if state == models.IMSRegStateNotRegistered && stored != "" {
			if err := h.setSCSCF(ctx, sub.MSISDN, scscfAssignment{}, models.IMSRegStateNotRegistered, now); err != nil {
				return h.unableToComply(msg, sar.SessionID), err
			}
		}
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
	return ans, nil
}
