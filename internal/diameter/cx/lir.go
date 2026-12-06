package cx

import (
	"context"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func (h *Handlers) LIR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var lir LIR
	if err := msg.Unmarshal(&lir); err != nil {
		h.log.Error("cx: LIR unmarshal failed", zap.Error(err))
		return avputil.ConstructFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	identity := normalizeMSISDN(string(lir.PublicIdentity))

	// Try MSISDN first, then IMSI.
	sub, err := h.store.GetIMSSubscriberByMSISDN(ctx, identity)
	if err == repository.ErrNotFound {
		sub, err = h.store.GetIMSSubscriberByIMSI(ctx, identity)
	}
	if err == repository.ErrNotFound {
		h.log.Warn("cx: LIR unknown identity", zap.String("identity", identity))
		return avputil.ConstructFailureAnswer(msg, lir.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), nil
	}
	if err != nil {
		return avputil.ConstructFailureAnswer(msg, lir.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// A blank stored name (a leftover from a failed SAR) is not an S-CSCF
	// name: TS 29.228 §6.1.4.1 step 3 requires Server-Name to "contain the
	// SIP URI of the server". Treat it as no S-CSCF assigned, as UAR does.
	if sub.SCSCF != nil && *sub.SCSCF != "" {
		h.log.Debug("cx: LIR success", zap.String("identity", identity))
		ans := buildCxAnswer(msg, lir.SessionID, h.originHost, h.originRealm)
		ans.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(*sub.SCSCF))
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
		return ans, nil
	}

	// No S-CSCF assigned: TS 29.228 §6.1.4.1 step 3, "not registered".
	// DIAMETER_UNREGISTERED_SERVICE when the identity has terminating
	// services related to the unregistered state or the request carries
	// Originating-Request; otherwise DIAMETER_ERROR_IDENTITY_NOT_REGISTERED.
	//
	// Each subscriber record holds one IMS subscription with one S-CSCF
	// name, so "at least one Public Identity within the IMS Subscription
	// with an S-CSCF name assigned" is already answered by sub.SCSCF.
	unregService := false
	if a, _ := msg.FindAVP(avpOriginatingRequest, Vendor3GPP); a != nil {
		unregService = true
	} else {
		var ifc *models.IFCProfile
		if sub.IFCProfileID != nil {
			ifc, err = h.store.GetIFCProfileByID(ctx, *sub.IFCProfileID)
			if err != nil && err != repository.ErrNotFound {
				return avputil.ConstructBaseFailureAnswer(msg, lir.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
			}
		}
		if ifc != nil {
			unregService, err = hasTerminatingUnregisteredService(ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc))
			if err != nil {
				// "If the HSS cannot fulfil the received request ... it shall
				// set Result-Code to DIAMETER_UNABLE_TO_COMPLY."
				h.log.Error("cx: LIR cannot read the iFC profile", zap.String("identity", identity), zap.Error(err))
				return avputil.ConstructBaseFailureAnswer(msg, lir.SessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
			}
		}
	}

	ans := buildCxAnswer(msg, lir.SessionID, h.originHost, h.originRealm)
	code := DiameterErrorIdentityNotRegistered
	if unregService {
		// "The Server-Capabilities AVP may be present. The HSS shall send the
		// same server capability set that is sent in the user registration
		// status response during the registration." UAR sends an empty set.
		ans.NewAVP(avpServerCapabilities, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{}})
		code = DiameterUnregisteredService
	}
	ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(code)),
	}})
	h.log.Debug("cx: LIR no S-CSCF assigned", zap.String("identity", identity),
		zap.Bool("unregistered_service", unregService), zap.Uint32("experimental_result", code))
	return ans, nil
}
