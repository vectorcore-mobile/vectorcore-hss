package rx

import (
	"context"
	"fmt"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const (
	// RxRequestTypePCSCFRestoration, Rx-Request-Type (TS 29.214 §5.3.31).
	RxRequestTypePCSCFRestoration = 2

	// Rx features this PCRF supports (TS 29.214 §5.4.1).
	rxFeatureList1 = uint32(1) // as announced in every AAA (buildRxAnswer)
	// Feature-List-ID 2 bit 0: PCSCF-Restoration-Enhancement (table 5.4.1.2).
	rxFeatureList2Restoration = uint32(1) << 0

	// PCSCF-Restoration-Indication (TS 29.212 §5.3.113), Unsigned32.
	avpPCSCFRestorationIndication = uint32(2826)
	pcscfRestoration              = 0 // PCSCF_RESTORATION

	// REQUESTED_SERVICE_NOT_AUTHORIZED, Rx Experimental-Result-Code
	// (TS 29.214 §5.5).
	DiameterRequestedServiceNotAuthorized = uint32(5063)

	authSessionStateNoStateMaintained = 1

	avpRxRequestType = uint32(533) // TS 29.214 §5.3.31
)

// restoration handles an AAR with Rx-Request-Type PCSCF_RESTORATION
// (TS 29.214 §4.4.7; TS 23.380 §5.5.2 steps 5-8). The PCRF keeps no state
// for it: the AAA carries Auth-Session-State NO_STATE_MAINTAINED and no Rx
// session is stored. Steps 6-7: the AAA is sent, then the Gx RAR with
// PCSCF-Restoration-Indication (TS 29.212 §4.5.18a) goes to the PCEF of the
// IMS PDN connection.
func (h *Handlers) restoration(ctx context.Context, msg *diam.Message, aar *AAR) *diam.Message {
	identity := extractSubscriberID(aar.SubscriptionIDs)
	offered := gx.OfferedFeatures(msg)

	// §4.4.7 and TS 29.212 §4.5.18a apply when the feature "is supported by
	// both" sides. Either side without it: REQUESTED_SERVICE_NOT_AUTHORIZED
	// (§5.5: the requested service "is not consistent with ... the supported
	// features in the IP-CAN network"), no RAR. Operator decision 2026-12-06.
	if offered[2]&rxFeatureList2Restoration == 0 {
		h.log.Warn("rx: P-CSCF restoration AAR without the PCSCF-Restoration-Enhancement feature",
			zap.String("subscriber", identity))
		return h.restorationAnswer(msg, aar.SessionID, offered, 0, DiameterRequestedServiceNotAuthorized)
	}

	rec, err := h.restorationBinding(ctx, msg, aar)
	if err == repository.ErrNotFound {
		// TS 29.213 §5.2: the PCRF performs session binding for P-CSCF
		// Restoration; a binding failure is IP-CAN_SESSION_NOT_AVAILABLE
		// (TS 29.214 §4.4.1).
		h.log.Warn("rx: P-CSCF restoration: no IMS PDN connection found", zap.String("subscriber", identity),
			zap.String("apn", string(aar.CalledStationID)))
		return h.restorationAnswer(msg, aar.SessionID, offered, 0, DiameterIPCANSessionNotAvailable)
	}
	if err != nil {
		h.log.Error("rx: P-CSCF restoration: Gx session lookup failed", zap.String("subscriber", identity), zap.Error(err))
		return h.restorationAnswer(msg, aar.SessionID, offered, diam.UnableToComply, 0)
	}
	if rec.PCEFRestoration == nil || !*rec.PCEFRestoration {
		h.log.Warn("rx: P-CSCF restoration: the PCEF did not offer PCSCF-Restoration-Enhancement",
			zap.String("subscriber", identity), zap.String("gx_session", *rec.PCRFSessionID),
			zap.String("pgw", *rec.ServingPGWPeer))
		return h.restorationAnswer(msg, aar.SessionID, offered, 0, DiameterRequestedServiceNotAuthorized)
	}

	gxSessionID, pgwPeer, pgwRealm := *rec.PCRFSessionID, *rec.ServingPGWPeer, ""
	if rec.ServingPGWRealm != nil {
		pgwRealm = *rec.ServingPGWRealm
	}
	h.async(func() {
		if err := h.sendGxRestorationRAR(pgwPeer, pgwRealm, gxSessionID); err != nil {
			h.log.Warn("rx: P-CSCF restoration: Gx RAR failed", zap.String("subscriber", identity),
				zap.String("gx_session", gxSessionID), zap.String("pgw", pgwPeer), zap.Error(err))
			return
		}
		h.log.Info("rx: P-CSCF restoration requested from the PCEF", zap.String("subscriber", identity),
			zap.String("gx_session", gxSessionID), zap.String("pgw", pgwPeer))
	})
	return h.restorationAnswer(msg, aar.SessionID, offered, diam.Success, 0)
}

// restorationBinding finds the IMS PDN connection (TS 29.214 §4.4.7): by the
// UE IP address if the AAR has one, otherwise by the IMSI in Subscription-Id
// and the APN in Called-Station-Id ("If the IP address is not available ...
// the P-CSCF shall include the IMSI in the Subscription-Id AVP and the APN in
// the Called-Station-Id AVP"; TS 23.380 §5.5.2 step 5 NOTE 3).
func (h *Handlers) restorationBinding(ctx context.Context, msg *diam.Message, aar *AAR) (*models.ServingAPN, error) {
	framedIP, framedIPv6 := []byte(aar.FramedIPAddress), avputil.FramedIPv6PrefixRaw(msg)
	if len(framedIP) > 0 || len(framedIPv6) > 0 {
		rec, _, err := bindRxToGxSession(ctx, h.store, extractSubscriberID(aar.SubscriptionIDs), framedIP, framedIPv6)
		return rec, err
	}
	imsi, apn := "", string(aar.CalledStationID)
	for _, id := range aar.SubscriptionIDs {
		if int(id.Type) == SubscriptionIDTypeIMSI {
			imsi = string(id.Data)
		}
	}
	if imsi == "" || apn == "" {
		return nil, repository.ErrNotFound
	}
	rec, err := h.store.GetServingAPNByIMSIAndAPN(ctx, imsi, apn)
	if err != nil {
		return nil, err
	}
	if rec.PCRFSessionID == nil || *rec.PCRFSessionID == "" || rec.ServingPGWPeer == nil || *rec.ServingPGWPeer == "" {
		return nil, repository.ErrNotFound
	}
	return rec, nil
}

// restorationAnswer builds the AAA for a P-CSCF restoration AAR: no state
// (§4.4.7: "shall include the Auth-Session-State AVP set to
// NO_STATE_MAINTAINED (1)"), Supported-Features per §5.4.1 (only when the
// AAR had them, and only the features both support), and either a
// Result-Code or an Rx Experimental-Result-Code.
func (h *Handlers) restorationAnswer(req *diam.Message, sessionID datatype.UTF8String, offered map[uint32]uint32, resultCode, experimental uint32) *diam.Message {
	ans := diam.NewMessage(req.Header.CommandCode, req.Header.CommandFlags&^diam.RequestFlag, AppIDRx, req.Header.HopByHopID, req.Header.EndToEndID, req.Dictionary())
	ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, sessionID))
	ans.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDRx))
	ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	if resultCode != 0 {
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode))
	} else {
		ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
			diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(experimental)),
		}})
	}
	ans.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(authSessionStateNoStateMaintained))
	for _, l := range []struct{ id, ours uint32 }{{1, rxFeatureList1}, {2, rxFeatureList2Restoration}} {
		if common := offered[l.id] & l.ours; common != 0 {
			ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(l.id)),
				diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(common)),
			}})
		}
	}
	return ans
}

// sendGxRestorationRAR asks the PCEF to restore the P-CSCF of the IMS PDN
// connection: Gx RAR with PCSCF-Restoration-Indication = PCSCF_RESTORATION
// (TS 29.212 §4.5.18a, §5.3.113; 'M' bit cleared, as for every AVP added
// with a feature, TS 29.212 §5.4.1). The RAA is logged by the generic RAA
// handler.
func (h *Handlers) sendGxRestorationRAR(pgwPeer, pgwRealm, gxSessionID string) error {
	conn, ok := h.peers.GetConn(pgwPeer)
	if !ok {
		return fmt.Errorf("PGW peer %q not connected", pgwPeer)
	}
	msg := diam.NewRequest(cmdRAR, appIDGx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	msg.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(appIDGx))
	msg.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(reAuthRequestTypeAuthorizeOnly))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(pgwPeer))
	if pgwRealm != "" {
		msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(pgwRealm))
	}
	msg.NewAVP(avpPCSCFRestorationIndication, avp.Vbit, Vendor3GPP, datatype.Unsigned32(pcscfRestoration))
	_, err := msg.WriteTo(conn)
	return err
}
