package swx

import (
	"context"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// unableToComply is the MAA for the cases TS 29.273 §8.1.2.1.2 does not
// specify (an unusable authentication scheme, no authentication data):
// "Exceptions to the cases specified here shall be treated by HSS as error
// situations, the Result-Code shall be set to DIAMETER_UNABLE_TO_COMPLY. No
// authentication information shall be returned." TS 29.273 §10.3 defines no
// code for them.
func (h *Handlers) unableToComply(msg *diam.Message, sessionID datatype.UTF8String) *diam.Message {
	return avputil.ConstructBaseFailureAnswer(msg, sessionID, h.originHost, h.originRealm, diam.UnableToComply)
}

func (h *Handlers) MAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var mar MAR
	if err := msg.Unmarshal(&mar); err != nil {
		h.log.Error("swx: MAR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	imsi := string(mar.UserName)
	scheme := requestedSIPAuthScheme(&mar)
	anid, hasSIPAuthenticationContext := requestedANID(&mar)
	hasSIPAuthorization := mar.SIPAuthDataItem != nil && len(mar.SIPAuthDataItem.SIPAuthorization) > 0
	numItems := uint32(mar.SIPNumberAuthItems)
	if numItems == 0 {
		numItems = 1
	}

	logFields := []zap.Field{
		zap.String("imsi", imsi),
		zap.String("scheme", scheme),
		zap.Uint32("rat_type", uint32(mar.RATType)),
		zap.Int32("an_trusted", int32(mar.ANTrusted)),
		zap.String("anid", anid),
		zap.Uint32("auth_items", numItems),
	}
	h.log.Debug("swx: MAR SIP-Auth-Data-Item decoded",
		zap.String("scheme", scheme),
		zap.Bool("has_sip_authorization", hasSIPAuthorization),
		zap.Bool("has_sip_authentication_context", hasSIPAuthenticationContext),
		zap.String("anid", anid),
	)
	if mar.SIPAuthDataItem != nil && !hasSIPAuthenticationContext {
		h.log.Debug("swx: MAR missing SIP-Authentication-Context inside SIP-Auth-Data-Item", logFields...)
	}
	h.log.Debug("swx: MAR received", logFields...)

	switch scheme {
	case schemeEAPAKA:
		h.log.Debug("swx: MAR selected EAP-AKA vector generation", logFields...)
	case schemeEAPAKAPrime:
		if anid == "" {
			h.log.Warn("swx: MAR rejected: ANID is required for EAP-AKA'", logFields...)
			return avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
		}
		h.log.Debug("swx: MAR selected EAP-AKA' vector generation", logFields...)
	case schemeEAPSIM:
		h.log.Warn("swx: MAR rejected: EAP-SIM is not allowed for EPS non-3GPP access", logFields...)
		return h.unableToComply(msg, mar.SessionID), nil
	default:
		h.log.Warn("swx: MAR rejected: unsupported SIP-Authentication-Scheme", logFields...)
		return h.unableToComply(msg, mar.SessionID), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	auc, err := h.store.GetAUCByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("swx: MAR unknown IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), err
	}
	if err != nil {
		return h.unableToComply(msg, mar.SessionID), err
	}

	// TS 29.273 §8.1.2.1.2 step 1 (user known) and step 5 (3GPP AAA Server
	// already assisting the user).
	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("swx: MAR unknown subscriber", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), err
	}
	if err != nil {
		return h.unableToComply(msg, mar.SessionID), err
	}
	aaa := h.newMARServingAAA(sub, &mar)
	if rej := aaa.check(msg, &mar); rej != nil {
		return rej, nil
	}

	profile, err := crypto.LoadProfile(ctx, h.store, auc.AlgorithmProfileID)
	if err != nil {
		h.log.Error("swx: MAR profile load failed", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}

	// TS 29.273 §8.1.2.1.2 step 6: "If the request indicates there is a
	// synchronization failure, the HSS shall process AUTS as described in 3GPP
	// TS 33.203 and return the requested authentication information. The
	// Result-Code shall be set to DIAMETER_SUCCESS." Only that request has a
	// SIP-Authorization (tables 8.1.2.1.1/2 and /3).
	if hasSIPAuthorization {
		info := []byte(mar.SIPAuthDataItem.SIPAuthorization)
		// TS 29.229 §6.3.11: "a fixed length of 30 octets", RAND || AUTS. Any
		// other length: RFC 6733 §7.1.5, as on Cx and Zh.
		if len(info) != 30 {
			h.log.Warn("swx: MAR SIP-Authorization is not RAND||AUTS", append(logFields, zap.Int("octets", len(info)))...)
			ans := avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.InvalidAVPValue)
			ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)),
			}})
			return ans, nil
		}
		var reset bool
		auc, reset, err = crypto.Resynchronise(ctx, h.store, auc, profile, info)
		if err != nil {
			h.log.Error("swx: MAR AUTS not processed", zap.String("imsi", imsi), zap.Error(err))
			return h.unableToComply(msg, mar.SessionID), err
		}
		if reset {
			h.log.Info("swx: MAR SQN re-synchronised", zap.String("imsi", imsi))
		} else {
			h.log.Warn("swx: MAR AUTS does not verify; SQN not reset", zap.String("imsi", imsi))
		}
	}

	// The separation bit of the AMF goes by the method, whatever the AUC has.
	// TS 33.402 §6.1: the HSS sends "an authentication vector with AMF
	// separation bit = 1 [...] for the EAP-AKA' procedures"; §8.2.2 step 4
	// (tunnel to an ePDG, EAP-AKA): "with AMF separation bit = 0".
	vecAUC, err := crypto.WithSeparationBit(auc, scheme == schemeEAPAKAPrime)
	if err != nil {
		h.log.Error("swx: MAR bad AMF", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}
	vec, err := crypto.GenerateEAPAKAVector(vecAUC, profile, h.store, ctx)
	if err != nil {
		h.log.Error("swx: MAR vector generation failed", zap.String("imsi", imsi), zap.Error(err))
		return h.unableToComply(msg, mar.SessionID), err
	}

	// The other GeoRed nodes get a value above the SQN of this vector, as for
	// Cx and Zh, so that they do not use it again.
	h.pub.PublishSQNUpdate(auc.AUCID, vec.SQN+32)

	ck := vec.CK
	ik := vec.IK
	if scheme == schemeEAPAKAPrime {
		var err error
		ck, ik, err = crypto.DeriveEAPAKAPrimeKeys(vec.CK, vec.IK, anid, vec.AUTN[:6])
		if err != nil {
			h.log.Warn("swx: MAR rejected: EAP-AKA' key derivation failed", append(logFields, zap.Error(err))...)
			return h.unableToComply(msg, mar.SessionID), err
		}
	}

	h.log.Debug("swx: MAR success", logFields...)
	aaa.commit(ctx)

	// SIP-Authenticate carries RAND || AUTN (32 bytes)
	sipAuthenticate := append(vec.RAND, vec.AUTN...)

	authDataAVPs := []*diam.AVP{
		diam.NewAVP(avpSIPItemNumber, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.UTF8String(scheme)),
		diam.NewAVP(avpSIPAuthenticate, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(sipAuthenticate)),
		diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(vec.XRES)),
		diam.NewAVP(avpConfidentialityKey, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(ck)),
		diam.NewAVP(avpIntegrityKey, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(ik)),
	}

	ans := avputil.ConstructSuccessAnswer(msg, mar.SessionID, h.originHost, h.originRealm, AppIDSWx)
	ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	ans.NewAVP(avpSIPNumberAuthItems, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	ans.NewAVP(avpSIPAuthDataItem, avp.Mbit|avp.Vbit, Vendor3GPP,
		&diam.GroupedAVP{AVP: authDataAVPs})
	return ans, nil
}

func requestedSIPAuthScheme(mar *MAR) string {
	if mar.SIPAuthDataItem == nil {
		return ""
	}
	scheme := strings.TrimSpace(string(mar.SIPAuthDataItem.SIPAuthenticationScheme))
	return strings.ReplaceAll(scheme, "′", "'")
}

func requestedANID(mar *MAR) (string, bool) {
	if mar.SIPAuthDataItem != nil {
		anid := strings.TrimSpace(string(mar.SIPAuthDataItem.SIPAuthenticationContext))
		if anid != "" {
			return anid, true
		}
	}
	return strings.TrimSpace(string(mar.ANID)), false
}
