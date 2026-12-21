package sh

import (
	"context"
	"fmt"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
)

const cmdPNR = uint32(309)

type pendingPNREntry struct {
	publicIdentity string
	destHost       string
	destRealm      string
}

// pnrRequest is one Sh-Notif (TS 29.328 §6.1.4) to send.
type pnrRequest struct {
	// publicIdentity is the User Identity "for which data has changed": the
	// one the AS subscribed with (table 6.1.4.1).
	publicIdentity string
	// userName is the Private Identity, "present only if the associated
	// request included the Private Identity" (table 6.1.4.1, D13).
	userName  *string
	destHost  string
	destRealm string
	userData  string
}

// sendPNRNow sends a Push-Notification-Request (TS 29.329 §6.1.7) to an
// Application Server, directly or through a relay (PeerLookup), and keeps it
// until its PNA arrives.
func (h *Handlers) sendPNRNow(r pnrRequest) {
	conn, ok := h.peers.GetConn(r.destHost)
	if !ok {
		h.log.Warn("sh: PNR skipped — AS not connected",
			zap.String("identity", r.publicIdentity), zap.String("as", r.destHost))
		return
	}

	sid := fmt.Sprintf("%s;%d;pnr", h.originHost, time.Now().UnixNano())
	msg := diam.NewRequest(cmdPNR, AppIDSh, nil)
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	// "{ Vendor-Specific-Application-Id }" (TS 29.329 §6.1.7).
	msg.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDSh)),
	}})
	msg.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(r.destHost))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(r.destRealm))
	msg.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(r.publicIdentity)),
	}})
	if r.userName != nil {
		msg.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(*r.userName))
	}
	msg.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(r.userData))

	if _, err := msg.WriteTo(conn); err != nil {
		h.log.Error("sh: PNR send failed",
			zap.String("identity", r.publicIdentity), zap.String("dest_host", r.destHost), zap.Error(err))
		return
	}
	h.pendingPNR.Store(sid, pendingPNREntry{
		publicIdentity: r.publicIdentity,
		destHost:       r.destHost,
		destRealm:      r.destRealm,
	})
	h.log.Info("sh: PNR sent - awaiting PNA",
		zap.String("identity", r.publicIdentity),
		zap.String("dest_host", r.destHost),
		zap.String("session_id", sid))
}

func (h *Handlers) PNA(conn diam.Conn, msg *diam.Message) {
	sidAVP, err := msg.FindAVP(avp.SessionID, 0)
	if err != nil {
		h.log.Warn("sh: PNA missing Session-Id")
		return
	}
	sid, ok := sidAVP.Data.(datatype.UTF8String)
	if !ok {
		h.log.Warn("sh: PNA Session-Id has unexpected type")
		return
	}

	entry, found := h.pendingPNR.LoadAndDelete(string(sid))
	if !found {
		h.log.Warn("sh: PNA for unknown session", zap.String("session_id", string(sid)))
		return
	}
	pending := entry.(pendingPNREntry)

	resultCode, experimental, ok := shAnswerResultCode(msg)
	if !ok {
		h.log.Warn("sh: PNA missing Result-Code / Experimental-Result",
			zap.String("identity", pending.publicIdentity),
			zap.String("dest_host", pending.destHost),
			zap.String("session_id", string(sid)))
		return
	}

	fields := []zap.Field{
		zap.String("identity", pending.publicIdentity),
		zap.String("dest_host", pending.destHost),
		zap.String("dest_realm", pending.destRealm),
		zap.String("session_id", string(sid)),
		zap.Uint32("result_code", resultCode),
		zap.Bool("experimental", experimental),
	}
	if conn != nil {
		fields = append(fields, zap.String("peer", conn.RemoteAddr().String()))
	}

	if resultCode != diam.Success {
		h.log.Warn("sh: PNA failure", fields...)
		// TS 29.328 §6.1.4.1: "If DIAMETER_ERROR_USER_UNKNOWN is received in
		// the Sh-Notif response, the HSS shall remove all of the subscription
		// to notification information subscribed by the AS related to the
		// specific User Identity" (D5). 5001 is a 3GPP Experimental-Result
		// code (TS 29.329 §6.2.2.1); as a Result-Code it is RFC 6733
		// DIAMETER_AVP_UNSUPPORTED.
		if experimental && resultCode == DiameterErrorUserUnknown && h.repoData != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			n, err := h.repoData.DeleteShSubscriptionsOfAS(ctx, pending.destHost, pending.publicIdentity)
			if err != nil {
				h.log.Error("sh: PNA user unknown, subscriptions not removed", append(fields, zap.Error(err))...)
				return
			}
			h.log.Info("sh: PNA user unknown, subscriptions of the AS removed", append(fields, zap.Int64("removed", n))...)
			// SH-5: replicate (Q77).
			h.pub.PublishShSubscriptionsOfAS(geored.PayloadShSubscriptionsOfAS{OriginHost: normalizeRealm(pending.destHost),
				UserIdentity: pending.publicIdentity})
		}
		return
	}

	h.log.Info("sh: PNA success", fields...)
}

// shAnswerResultCode returns the answer's Result-Code, or its
// Experimental-Result-Code with experimental true.
func shAnswerResultCode(msg *diam.Message) (code uint32, experimental bool, ok bool) {
	if a, err := msg.FindAVP(avp.ResultCode, 0); err == nil {
		if rc, ok := a.Data.(datatype.Unsigned32); ok {
			return uint32(rc), false, true
		}
	}

	if a, err := msg.FindAVP(avp.ExperimentalResult, 0); err == nil {
		if grp, ok := a.Data.(*diam.GroupedAVP); ok {
			for _, child := range grp.AVP {
				if child.Code != avp.ExperimentalResultCode {
					continue
				}
				if rc, ok := child.Data.(datatype.Unsigned32); ok {
					return uint32(rc), true, true
				}
			}
		}
	}

	return 0, false, false
}
