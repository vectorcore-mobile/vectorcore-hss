package swx

import (
	"context"
	"fmt"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const cmdPPR = uint32(305)

// SendPPRForIMSI pushes the current Non-3GPP-User-Data to the AAA Server on
// record for imsi (serving_aaa). Used after the subscriber's PGW identity
// changed via S6a NOR, so the AAA (and through it the ePDG/TWAN and PGW) sees
// the PGW now serving each APN (TS 29.273 §8.1.2.3). No-op when no AAA is
// serving the subscriber.
func (h *Handlers) SendPPRForIMSI(imsi string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	cancel()
	if err != nil {
		if err != repository.ErrNotFound {
			h.log.Error("swx: PPR lookup failed", zap.String("imsi", imsi), zap.Error(err))
		}
		return
	}
	if sub.ServingAAA == nil || *sub.ServingAAA == "" {
		h.log.Debug("swx: PPR skipped — no serving AAA", zap.String("imsi", imsi))
		return
	}
	realm := ""
	if sub.ServingAAARealm != nil {
		realm = *sub.ServingAAARealm
	}
	h.SendPPR(imsi, *sub.ServingAAA, realm, sub.Enabled == nil || *sub.Enabled)
}

// SendPPR sends a Push-Profile-Request to the AAA Server serving the
// non-3GPP subscriber, pushing updated Non-3GPP-User-Data.
func (h *Handlers) SendPPR(imsi, destHost, destRealm string, accessAllowed bool) {
	conn, ok := h.peers.GetConn(destHost)
	if !ok {
		h.log.Warn("swx: PPR skipped — AAA server not connected",
			zap.String("imsi", imsi), zap.String("aaa", destHost))
		return
	}

	accessStatus := Non3GPPAccessAllowed
	if !accessAllowed {
		accessStatus = Non3GPPAccessBarred
	}
	userData := &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpNon3GPPIPAccess, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.Enumerated(accessStatus)),
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if sub, err := h.store.GetSubscriberByIMSI(ctx, imsi); err == nil {
		userData = h.buildNon3GPPUserData(ctx, sub, accessStatus)
	} else {
		h.log.Warn("swx: PPR using access-only profile",
			zap.String("imsi", imsi), zap.Error(err))
	}

	sid := fmt.Sprintf("%s;%d;ppr", h.originHost, time.Now().UnixNano())
	msg := diam.NewRequest(cmdPPR, AppIDSWx, dict.Default)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	msg.AddAVP(newSWxVendorSpecificApplicationID())
	msg.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(destHost))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(destRealm))
	msg.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	msg.NewAVP(avpNon3GPPUserData, avp.Mbit|avp.Vbit, Vendor3GPP,
		userData)

	h.trackSWxTransaction(msg, sid, imsi)
	if _, err := msg.WriteTo(conn); err != nil {
		h.forgetSWxTransaction(msg, sid)
		h.log.Error("swx: PPR send failed",
			zap.String("imsi", imsi),
			zap.String("dest_host", destHost),
			zap.Uint32("application_id", AppIDSWx),
			zap.Uint32("command_code", cmdPPR),
			zap.Error(err))
		return
	}
	h.log.Info("swx: PPR sent",
		zap.String("imsi", imsi),
		zap.String("dest_host", destHost),
		zap.Uint32("application_id", AppIDSWx),
		zap.Uint32("command_code", cmdPPR),
		zap.Bool("has_non_3gpp_user_data", userData != nil))
}
