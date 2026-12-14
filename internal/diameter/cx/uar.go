package cx

import (
	"context"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func (h *Handlers) UAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var uar UAR
	if err := msg.Unmarshal(&uar); err != nil {
		h.log.Error("cx: UAR unmarshal failed", zap.Error(err))
		return h.unableToComply(msg, ""), err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Normalize identities — strip SIP URI scheme and @domain before DB lookup.
	msisdn := normalizeMSISDN(string(uar.PublicIdentity))
	imsi := normalizeIMSI(string(uar.UserName))
	identity := msisdn

	// TS 29.228 §6.1.1.1 step 1: "Check that the Private User Identity and
	// the Public User Identity exists in the HSS." The Public Identity is
	// looked up by MSISDN, then by IMSI (the IMSI-derived public identity,
	// sip:<imsi>@<ims domain>, is in the default iFC template); the Private
	// Identity by the IMSI in its user part.
	sub, err := h.store.GetIMSSubscriberByMSISDN(ctx, msisdn)
	if err == repository.ErrNotFound {
		sub, err = h.store.GetIMSSubscriberByIMSI(ctx, msisdn)
	}
	if err != nil && err != repository.ErrNotFound {
		return h.unableToComply(msg, uar.SessionID), err
	}
	privSub, perr := h.store.GetIMSSubscriberByIMSI(ctx, imsi)
	if perr != nil && perr != repository.ErrNotFound {
		return h.unableToComply(msg, uar.SessionID), perr
	}
	if err == repository.ErrNotFound || perr == repository.ErrNotFound {
		h.log.Warn("cx: UAR unknown identity", zap.String("public", string(uar.PublicIdentity)),
			zap.String("private", string(uar.UserName)),
			zap.Bool("public_known", err == nil), zap.Bool("private_known", perr == nil))
		return avputil.ConstructFailureAnswer(msg, uar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), nil
	}
	// Step 3: "Check that the Public User Identity received in the request
	// is associated with the Private User Identity received in the request.
	// If not Experimental-Result-Code shall be set to
	// DIAMETER_ERROR_IDENTITIES_DONT_MATCH." One Private Identity per IMS
	// subscriber record: associated means the same record.
	if sub.IMSSubscriberID != privSub.IMSSubscriberID {
		h.log.Warn("cx: UAR identities don't match", zap.String("public", string(uar.PublicIdentity)),
			zap.String("private", string(uar.UserName)))
		return avputil.ConstructFailureAnswer(msg, uar.SessionID, h.originHost, h.originRealm, DiameterErrorIdentitiesNotMatch), nil
	}

	// Treat empty string the same as nil — a leftover from a failed SAR.
	scscf := ""
	if sub.SCSCF != nil && *sub.SCSCF != "" {
		scscf = *sub.SCSCF
	}

	h.log.Debug("cx: UAR success", zap.String("identity", identity), zap.String("scscf", scscf))
	ans := buildCxAnswer(msg, uar.SessionID, h.originHost, h.originRealm)

	uatType := int(uar.UserAuthorizationType)

	// REGISTRATION_AND_CAPABILITIES: the I-CSCF could not reach the assigned
	// S-CSCF and selects another. TS 29.228 §6.1.1.1 step 5: "The HSS may
	// return the Server-Capabilities AVP ... Result-Code shall be set to
	// DIAMETER_SUCCESS. The HSS shall not return any S-CSCF name. Stop
	// processing." Same for an IMS Emergency Registration. IMS Restoration
	// Procedures are not supported, so no S-CSCF reassignment pending flag.
	if uatType == UATRegistrationAndCapabilities {
		ans.AddAVP(h.serverCapabilities())
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
		return ans, nil
	}

	// DE_REGISTRATION, TS 29.228 §6.1.1.1 step 6:
	//   - Registered or Unregistered: "the HSS shall return the stored S-CSCF
	//     name ... Result-Code shall be set to DIAMETER_SUCCESS".
	//   - Not Registered: "If the value of User-Authorization-Type is
	//     DE_REGISTRATION and the Authentication pending flag is set, the HSS
	//     shall return the stored S-CSCF name and Experimental-Result-Code set
	//     to DIAMETER_SUCCESS ... Otherwise, if Authentication pending flag is
	//     not set, the HSS shall not return any S-CSCF name or S-CSCF
	//     capabilities. The HSS shall set the Experimental-Result-Code to
	//     DIAMETER_ERROR_IDENTITY_NOT_REGISTERED in the response."
	// DIAMETER_SUCCESS is a base protocol code (RFC 6733 §7.1.2) and goes in
	// Result-Code, as in the other cases of this step: as an
	// Experimental-Result-Code, 2001 is DIAMETER_FIRST_REGISTRATION
	// (TS 29.229 §6.2.1.1).
	if uatType == UATDeRegistration {
		if sub.RegState() == models.IMSRegStateNotRegistered && !authPending(sub) {
			ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterErrorIdentityNotRegistered)),
			}})
			return ans, nil
		}
		if scscf != "" {
			ans.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(scscf))
		}
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
		return ans, nil
	}

	if scscf != "" {
		// Subscriber already has an S-CSCF — subsequent registration.
		ans.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(scscf))
		ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
			diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterSubsequentRegistration)),
		}})
		return ans, nil
	}

	// No S-CSCF assigned yet — first registration. TS 29.228 §6.1.1.1 step 6:
	// "the HSS may return the Server-Capabilities AVP, which enables the
	// I-CSCF to select an S-CSCF ... The HSS shall not return any S-CSCF
	// name." scscf_pool entries go inside Server-Capabilities (§6.7).
	ans.AddAVP(h.serverCapabilities())
	ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(DiameterFirstRegistration)),
	}})
	return ans, nil
}
