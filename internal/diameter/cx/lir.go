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

func (h *Handlers) lir(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var lir LIR
	if err := msg.Unmarshal(&lir); err != nil {
		h.log.Error("cx: LIR unmarshal failed", zap.Error(err))
		return h.unableToComply(msg, ""), err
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
		return h.unableToComply(msg, lir.SessionID), err
	}

	// Step 2 is for Public Service Identities, which this HSS does not hold.
	// Step 2a: "If IMS Restoration procedures are supported, the HSS shall
	// check if User-Authorization-Type was received in the request, and if
	// the value is REGISTRATION_AND_CAPABILITIES: ... the HSS may return the
	// Server-Capabilities AVP ... Also the HSS shall set the S-CSCF
	// reassignment pending flag and allow overwriting of the S-CSCF name in
	// the next SAR request, which enables the I-CSCF to select an S-CSCF. The
	// Result-Code shall be set to DIAMETER_SUCCESS. The HSS shall not return
	// any S-CSCF name. Stop processing." The flag is kept only while an
	// S-CSCF name is stored (see storeSCSCF): with none there is nothing to
	// overwrite.
	if lirRegistrationAndCapabilities(msg) {
		if sub.SCSCF != nil && *sub.SCSCF != "" && !reassignPending(sub) {
			c := scscfChange{reassignPending: boolp(true)}
			if err := h.storeSCSCF(ctx, sub.MSISDN, storedAssignment(sub), c, time.Now()); err != nil {
				return h.unableToComply(msg, lir.SessionID), err
			}
		}
		h.log.Info("cx: LIR REGISTRATION_AND_CAPABILITIES: S-CSCF may be reassigned", zap.String("identity", identity))
		ans := buildCxAnswer(msg, lir.SessionID, h.originHost, h.originRealm)
		ans.AddAVP(h.serverCapabilities())
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
		return ans, nil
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
				return h.unableToComply(msg, lir.SessionID), err
			}
		}
		if ifc != nil {
			unregService, err = hasTerminatingUnregisteredService(ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc))
			if err != nil {
				// "If the HSS cannot fulfil the received request ... it shall
				// set Result-Code to DIAMETER_UNABLE_TO_COMPLY."
				h.log.Error("cx: LIR cannot read the iFC profile", zap.String("identity", identity), zap.Error(err))
				return h.unableToComply(msg, lir.SessionID), nil
			}
		}
	}

	ans := buildCxAnswer(msg, lir.SessionID, h.originHost, h.originRealm)
	code := DiameterErrorIdentityNotRegistered
	if unregService {
		// "The Server-Capabilities AVP may be present. The HSS shall send the
		// same server capability set that is sent in the user registration
		// status response during the registration."
		ans.AddAVP(h.serverCapabilities())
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

// lirRegistrationAndCapabilities reports User-Authorization-Type
// REGISTRATION_AND_CAPABILITIES in a LIR (TS 29.228 table 6.1.4.1: present
// "if IMS Restoration Procedures are supported and the S-CSCF currently
// assigned to the Public User Identity in the HSS cannot be contacted").
func lirRegistrationAndCapabilities(msg *diam.Message) bool {
	a, err := msg.FindAVP(avpUserAuthorizationType, Vendor3GPP)
	if err != nil || a == nil {
		return false
	}
	v, ok := a.Data.(datatype.Enumerated)
	return ok && int(v) == UATRegistrationAndCapabilities
}
