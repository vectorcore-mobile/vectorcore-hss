package cx

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func (h *Handlers) mar(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var mar MAR
	if err := msg.Unmarshal(&mar); err != nil {
		h.log.Error("cx: MAR unmarshal failed", zap.Error(err))
		return h.unableToComply(msg, ""), err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	imsi := normalizeIMSI(string(mar.UserName))

	// Look up IMS subscriber by IMSI.
	sub, err := h.store.GetIMSSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("cx: MAR unknown IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), err
	}
	if err != nil {
		return h.unableToComply(msg, mar.SessionID), err
	}

	// Look up AUC record for auth material.
	auc, err := h.store.GetAUCByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("cx: MAR no AUC for IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUserUnknown), err
	}
	if err != nil {
		return h.unableToComply(msg, mar.SessionID), err
	}

	// Determine auth scheme.
	// Per 3GPP TS 29.229 §6.3.4, the S-CSCF sends "unknown" on the first MAR
	// to let the HSS choose the scheme. Treat "unknown" (and empty) as the
	// default Digest-AKAv1-MD5.
	scheme := "Digest-AKAv1-MD5"
	if mar.SIPAuthDataItem != nil {
		s := string(mar.SIPAuthDataItem.SIPAuthenticationScheme)
		if s != "" && !strings.EqualFold(s, "unknown") {
			scheme = s
		}
	}

	isAKA := strings.Contains(scheme, "AKA") ||
		strings.EqualFold(scheme, "Digest-AKAv1-MD5") ||
		strings.EqualFold(scheme, "Digest-AKAv2-SHA-256")

	if !isAKA {
		h.log.Warn("cx: MAR unsupported auth scheme", zap.String("scheme", scheme))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, DiameterErrorAuthSchemeNotSupported), nil
	}

	profile, err := crypto.LoadProfile(ctx, h.store, auc.AlgorithmProfileID)
	if err != nil {
		h.log.Error("cx: MAR profile load failed", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}

	if mar.SIPAuthDataItem != nil && len(mar.SIPAuthDataItem.SIPAuthorization) > 0 {
		var ans *diam.Message
		auc, ans, err = h.marResync(ctx, msg, &mar, sub, auc, profile)
		if ans != nil || err != nil {
			return ans, err
		}
	}

	v, err := crypto.GenerateEAPAKAVector(auc, profile, h.store, ctx)
	if err != nil {
		h.log.Error("cx: MAR vector generation failed", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}
	// The vector used SQN v.SQN and moved it on by one SEQ (32); the other
	// GeoRed nodes take the new value, as for the S6a AIR.
	h.pub.PublishSQNUpdate(auc.AUCID, v.SQN+32)

	if err := h.marAssignSCSCF(ctx, &mar, sub); err != nil {
		h.log.Error("cx: MAR S-CSCF name not stored", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}

	// SIP-Authenticate = RAND(16) || AUTN(16)
	sipAuth := append(v.RAND, v.AUTN...)

	ans := buildCxAnswer(msg, mar.SessionID, h.originHost, h.originRealm)
	// Echo back the private identity exactly as received (e.g. "IMSI@ims.domain"),
	// matching PyHSS behaviour — S-CSCF uses this to correlate the response.
	ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(mar.UserName))
	ans.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(mar.PublicIdentity))
	ans.NewAVP(avpSIPNumberAuthItems, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	ans.NewAVP(avpSIPAuthDataItem, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avpSIPItemNumber, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(0)),
			diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(scheme)),
			diam.NewAVP(avpSIPAuthenticate, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(sipAuth)),
			diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(v.XRES)),
			diam.NewAVP(avpConfidentialityKey, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(v.CK)),
			diam.NewAVP(avpIntegrityKey, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(v.IK)),
		},
	})
	ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
	return ans, nil
}

// marResync is TS 29.228 §6.3.1 step 4, a MAR for an IMS-AKA
// synchronisation failure: "the HSS shall compare the S-CSCF name received
// in the request to the S-CSCF name stored in the HSS: If they are identical
// the HSS shall process AUTS as described in TS 33.203 and return the
// requested authentication information. The Result-Code shall be set to
// DIAMETER_SUCCESS." TS 33.203 §6.1.3: "The HSS checks the AUTS as in clause
// 6.3.5 of TS 33.102". It returns the AUC to generate the vector from, or
// the answer that ends the MAR.
func (h *Handlers) marResync(ctx context.Context, msg *diam.Message, mar *MAR, sub *models.IMSSubscriber,
	auc *models.AUC, profile *models.AlgorithmProfile) (*models.AUC, *diam.Message, error) {
	imsi := normalizeIMSI(string(mar.UserName))
	info := []byte(mar.SIPAuthDataItem.SIPAuthorization)

	// TS 29.229 §6.3.11: "The Authorization Information has a fixed length
	// of 30 octets; the 16 most significant octets shall contain the RAND,
	// the 14 least significant octets shall contain the AUTS." Any other
	// length: RFC 6733 §7.1.5 DIAMETER_INVALID_AVP_VALUE, which "MUST
	// include the offending AVPs within a Failed-AVP AVP" (operator
	// decision 2026-12-14).
	if len(info) != 30 {
		h.log.Warn("cx: MAR SIP-Authorization is not RAND||AUTS", zap.String("imsi", imsi), zap.Int("octets", len(info)))
		ans := buildCxAnswer(msg, mar.SessionID, h.originHost, h.originRealm)
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.InvalidAVPValue))
		ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)),
		}})
		return nil, ans, nil
	}

	// Only identical names are covered by step 4; §6.3.1: "Exceptions to the
	// cases specified here shall be treated by HSS as error situations, the
	// Result-Code shall be set to DIAMETER_UNABLE_TO_COMPLY. No
	// authentication information shall be returned." Nothing is stored
	// (§8.1: a MAR with AUTS never overwrites the name).
	stored := ""
	if sub.SCSCF != nil {
		stored = *sub.SCSCF
	}
	if stored == "" || stored != string(mar.ServerName) {
		h.log.Warn("cx: MAR synchronisation failure from an S-CSCF other than the assigned one",
			zap.String("imsi", imsi), zap.String("assigned", stored), zap.String("requesting", string(mar.ServerName)))
		return nil, h.unableToComply(msg, mar.SessionID), nil
	}

	// TS 33.102 §6.3.5: the HSS cannot tell whether SQN_HE "would be
	// accepted by the USIM" (steps 2, 3; the USIM's parameters, Annex C), so
	// it always verifies AUTS (step 4) and, if it verifies, resets SQN_HE
	// (step 5) as the S6a AIR does: to SQN_MS + 100 (operator decision
	// 2026-12-14).
	sqnMS, err := crypto.ResyncSQNFull(auc, profile, info)
	if errors.Is(err, crypto.ErrResyncMACS) {
		// "6. The HE/AuC sends an authentication data response with a new
		// batch of authentication vectors": also when AUTS does not verify,
		// from the unchanged SQN (operator decision 2026-12-14).
		h.log.Warn("cx: MAR AUTS does not verify; SQN not reset", zap.String("imsi", imsi))
		return auc, nil, nil
	}
	if err != nil {
		h.log.Error("cx: MAR AUTS not processed", zap.String("imsi", imsi), zap.Error(err))
		return nil, h.unableToComply(msg, mar.SessionID), err
	}
	newSQN := sqnMS + 100
	if err := h.store.ResyncSQN(ctx, auc.AUCID, newSQN); err != nil {
		h.log.Error("cx: MAR SQN reset failed", zap.String("imsi", imsi), zap.Error(err))
		return nil, h.unableToComply(msg, mar.SessionID), err
	}
	h.pub.PublishSQNUpdate(auc.AUCID, newSQN)
	reloaded, err := h.store.GetAUCByIMSI(ctx, imsi)
	if err != nil {
		return nil, h.unableToComply(msg, mar.SessionID), err
	}
	h.log.Info("cx: MAR SQN re-synchronised", zap.String("imsi", imsi))
	return reloaded, nil, nil
}

// marAssignSCSCF applies TS 29.228 §6.3.1 step 5 ("Check the registration
// status of the Public User Identity received in the request") to the S-CSCF
// name of the MAR. It runs once the authentication data can be returned, so
// that a MAR that ends in an error changes nothing.
//
//   - Registered, name different: "the HSS shall overwrite the S-CSCF name
//     ... [and] shall set the Public User Identity's authentication pending
//     flag which is specific to the Private User Identity received in the
//     request". Then §8.1.1 (cancellation of the old S-CSCF).
//   - Registered, name identical: authentication data only.
//   - Unregistered or Not Registered, name different or none stored: "the
//     HSS shall store the S-CSCF name ... [and] shall set the ...
//     authentication pending flag".
//   - Unregistered or Not Registered, name identical: set the flag.
//
// The flag is set "If authentication scheme is neither NASS-Bundled nor
// GIBA"; this HSS answers IMS-AKA only. The registration state is not
// changed: SAR sets it (§6.1.2.1). It is written all the same, because a row
// without a stored state reads as Registered once it has a name
// (models.IMSSubscriber.RegState).
//
// A MAR for a synchronisation failure never changes the name, §8.1: "If the
// new and previously assigned S-CSCF names sent in the
// Multimedia-Auth-Request command are different and the
// Multimedia-Auth-Request is not indicating synchronisation failure (i.e. the
// request does not contain auts parameter), then the HSS shall overwrite the
// S-CSCF name." Step 4 handles that MAR without reaching step 5.
//
// The RTR, PPR and §8.1.1 address is the S-CSCF "which originated the last
// update of the name" (TS 29.228 tables 6.1.3.1, 6.2.2.1), so the MAR's
// Origin-Host and Origin-Realm are stored with the name. The Private
// Identity stored is the MAR's User-Name; a subscriber row has one.
func (h *Handlers) marAssignSCSCF(ctx context.Context, mar *MAR, sub *models.IMSSubscriber) error {
	if mar.SIPAuthDataItem != nil && len(mar.SIPAuthDataItem.SIPAuthorization) > 0 {
		return nil
	}
	requesting := string(mar.ServerName)
	if requesting == "" {
		// Server-Name is mandatory in the MAR (TS 29.229 §6.1.7); there is
		// no name to store.
		h.log.Warn("cx: MAR without Server-Name; S-CSCF name not stored", zap.String("msisdn", sub.MSISDN))
		return nil
	}
	stored := ""
	if sub.SCSCF != nil {
		stored = *sub.SCSCF
	}
	state := sub.RegState()
	if state == models.IMSRegStateRegistered && stored == requesting {
		return nil
	}

	now := time.Now()
	pending := true
	a := storedAssignment(sub)
	if stored != requesting {
		name, peer, realm, priv := requesting, string(mar.OriginHost), string(mar.OriginRealm), string(mar.UserName)
		a = scscfAssignment{name: &name, peer: &peer, realm: &realm, privateID: &priv}
	}
	old := *sub
	c := scscfChange{state: &state, authPending: &pending}
	if state == models.IMSRegStateRegistered && stored != requesting && reassignPending(sub) {
		// "If IMS restoration procedures are supported and the S-CSCF
		// reassignment pending flag is set, the HSS shall reset the flag and
		// keep the S-CSCF restoration information associated with the Public
		// User Identity."
		c.reassignPending = boolp(false)
	}
	if err := h.storeSCSCF(ctx, sub.MSISDN, a, c, now); err != nil {
		return err
	}
	if state == models.IMSRegStateRegistered {
		h.cancelOldSCSCF(&old, string(mar.OriginHost))
	}
	return nil
}

// cancelOldSCSCF is TS 29.228 §8.1.1, after a MAR has overwritten the S-CSCF
// name of a registered user: "the HSS should de-register the registrations
// in the old S-CSCF by using the Registration-Termination-Request command. In
// this case, the HSS shall first check whether the deregistration is really
// required by comparing the Diameter client address of the newly assigned
// S-CSCF received in the MAR command to the Diameter client address stored
// in the HSS. If the Diameter client addresses match, the deregistration
// shall not be initiated."
//
// IMS Restoration Procedures are supported, so: "Registration-Termination-
// Request shall be sent for all Public User Identities (with their
// associated Private User Identities), with Deregistration-Reason AVP value
// set to NEW_SERVER_ASSIGNED." A subscriber row is one implicit registration
// set with one Private Identity: one RTR, NEW_SERVER_ASSIGNED, listing every
// public identity. It is sent in the background; the outcome is logged and
// does not change the stored state, which now belongs to the new S-CSCF.
func (h *Handlers) cancelOldSCSCF(old *models.IMSSubscriber, newPeer string) {
	if old.SCSCFPeer != nil && *old.SCSCFPeer == newPeer {
		return
	}
	h.background(func(ctx context.Context) {
		ifc, err := h.profileOf(ctx, old)
		if err != nil {
			h.log.Warn("cx: RTR NEW_SERVER_ASSIGNED to the old S-CSCF not sent: iFC profile lookup failed",
				zap.String("msisdn", old.MSISDN), zap.Error(err))
			return
		}
		res, err := h.SendRTR(ctx, old, ifc, RTRReasonNewServerAssigned, "")
		switch {
		case err != nil:
			h.log.Warn("cx: RTR NEW_SERVER_ASSIGNED to the old S-CSCF failed",
				zap.String("msisdn", old.MSISDN), zap.String("scscf", scscfOf(old)), zap.Error(err))
		case !res.Success():
			h.log.Warn("cx: old S-CSCF refused RTR NEW_SERVER_ASSIGNED",
				zap.String("msisdn", old.MSISDN), zap.String("scscf", scscfOf(old)), zap.Stringer("result", res))
		default:
			h.log.Info("cx: old S-CSCF de-registered the user (NEW_SERVER_ASSIGNED)",
				zap.String("msisdn", old.MSISDN), zap.String("scscf", scscfOf(old)))
		}
	})
}
