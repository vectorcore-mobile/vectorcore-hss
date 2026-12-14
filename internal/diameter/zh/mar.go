package zh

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

// DiameterErrorIdentityUnknown is DIAMETER_ERROR_IDENTITY_UNKNOWN (TS 29.109
// §6.2.2.1): "If the User-Name (IMPI) or Public-Identity (IMPU) from the BSF
// is totally unknown to the HSS, the error situation 5401 is raised" (§4.2 step 2).
// The Cx codes "are useless and therefore not required in Zh" (§6.2.2).
const DiameterErrorIdentityUnknown = uint32(5401)

func (h *Handlers) MAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var mar MAR
	if err := msg.Unmarshal(&mar); err != nil {
		h.log.Error("zh: MAR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// User-Name carries the IMPI, typically IMSI@realm — strip the realm.
	impi := string(mar.UserName)
	imsi := strings.SplitN(impi, "@", 2)[0]

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	auc, err := h.store.GetAUCByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("zh: MAR unknown IMSI", zap.String("imsi", imsi), zap.String("impi", impi))
		return avputil.ConstructFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, DiameterErrorIdentityUnknown), err
	}
	// No authentication data: TS 29.109 §4.2 step 2, "Exceptions to the cases
	// specified here shall be treated by HSS as error situations. The
	// Result-Code shall be set to DIAMETER_UNABLE_TO_COMPLY and no
	// authentication or GUSS information shall be returned."
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	profile, err := crypto.LoadProfile(ctx, h.store, auc.AlgorithmProfileID)
	if err != nil {
		h.log.Error("zh: MAR profile load failed", zap.String("imsi", imsi), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// TS 29.109 §4.2 step 2: "If the request indicates that there is a
	// synchronization failure, the HSS shall process AUTS as described in
	// 3GPP TS 33.203 [31] and return the requested authentication
	// information. The Result-Code shall be set to DIAMETER_SUCCESS."
	if mar.SIPAuthDataItem != nil && len(mar.SIPAuthDataItem.SIPAuthorization) > 0 {
		var ans *diam.Message
		auc, ans, err = h.marResync(ctx, msg, &mar, imsi, auc, profile)
		if ans != nil || err != nil {
			return ans, err
		}
	}

	vec, err := crypto.GenerateEAPAKAVector(auc, profile, h.store, ctx)
	if err != nil {
		h.log.Error("zh: MAR vector generation failed", zap.String("imsi", imsi), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	// The vector used SQN vec.SQN and moved it on by one SEQ (32); the other
	// GeoRed nodes take the new value, as for Cx and the S6a AIR.
	h.pub.PublishSQNUpdate(auc.AUCID, vec.SQN+32)

	h.log.Debug("zh: MAR success", zap.String("imsi", imsi))

	// SIP-Authenticate carries RAND || AUTN (32 bytes), same as SWx.
	sipAuthenticate := append(vec.RAND, vec.AUTN...)

	authDataAVPs := []*diam.AVP{
		diam.NewAVP(avpSIPItemNumber, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.UTF8String(schemeDigestAKAv1)),
		diam.NewAVP(avpSIPAuthenticate, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(sipAuthenticate)),
		diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(vec.XRES)),
		diam.NewAVP(avpConfidentialityKey, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(vec.CK)),
		diam.NewAVP(avpIntegrityKey, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(vec.IK)),
	}

	ans := avputil.ConstructSuccessAnswer(msg, mar.SessionID, h.originHost, h.originRealm, AppIDZh)
	ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	ans.NewAVP(avpSIPNumberAuthItems, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	ans.NewAVP(avpSIPAuthDataItem, avp.Mbit|avp.Vbit, Vendor3GPP,
		&diam.GroupedAVP{AVP: authDataAVPs})
	return ans, nil
}

// marResync processes the AUTS of a MAR for a synchronization failure, as
// the Cx MAR does (TS 29.109 §4.2 step 2 -> TS 33.203 §6.1.3 -> TS 33.102
// §6.3.5). It returns the AUC to generate the vector from, or the answer to
// send instead.
func (h *Handlers) marResync(ctx context.Context, msg *diam.Message, mar *MAR, imsi string,
	auc *models.AUC, profile *models.AlgorithmProfile) (*models.AUC, *diam.Message, error) {
	info := []byte(mar.SIPAuthDataItem.SIPAuthorization)

	// TS 29.229 §6.3.11 (used by Zh "according to 3GPP TS 29.228"): "The
	// Authorization Information has a fixed length of 30 octets; the 16 most
	// significant octets shall contain the RAND, the 14 least significant
	// octets shall contain the AUTS." Any other length: RFC 6733 §7.1.5
	// DIAMETER_INVALID_AVP_VALUE with the AVP in Failed-AVP, as on Cx.
	if len(info) != 30 {
		h.log.Warn("zh: MAR SIP-Authorization is not RAND||AUTS", zap.String("imsi", imsi), zap.Int("octets", len(info)))
		ans := avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.InvalidAVPValue)
		ans.NewAVP(avp.FailedAVP, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)),
		}})
		return nil, ans, nil
	}

	// TS 33.102 §6.3.5: AUTS is verified (step 4) and, if it verifies,
	// SQN_HE is reset (step 5) to SQN_MS + 100, as for Cx and the S6a AIR.
	// If it does not verify, "6. The HE/AuC sends an authentication data
	// response with a new batch of authentication vectors" from the
	// unchanged SQN (operator decisions 2026-12-14, fix G).
	sqnMS, err := crypto.ResyncSQNFull(auc, profile, info)
	if errors.Is(err, crypto.ErrResyncMACS) {
		h.log.Warn("zh: MAR AUTS does not verify; SQN not reset", zap.String("imsi", imsi))
		return auc, nil, nil
	}
	unable := func() *diam.Message {
		return avputil.ConstructBaseFailureAnswer(msg, mar.SessionID, h.originHost, h.originRealm, diam.UnableToComply)
	}
	if err != nil {
		h.log.Error("zh: MAR AUTS not processed", zap.String("imsi", imsi), zap.Error(err))
		return nil, unable(), err
	}
	newSQN := sqnMS + 100
	if err := h.store.ResyncSQN(ctx, auc.AUCID, newSQN); err != nil {
		h.log.Error("zh: MAR SQN reset failed", zap.String("imsi", imsi), zap.Error(err))
		return nil, unable(), err
	}
	h.pub.PublishSQNUpdate(auc.AUCID, newSQN)
	reloaded, err := h.store.GetAUCByIMSI(ctx, imsi)
	if err != nil {
		return nil, unable(), err
	}
	h.log.Info("zh: MAR SQN re-synchronised", zap.String("imsi", imsi))
	return reloaded, nil, nil
}
