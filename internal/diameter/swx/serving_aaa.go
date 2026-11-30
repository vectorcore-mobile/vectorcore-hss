package swx

import (
	"context"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// servingAAA returns the 3GPP AAA Server recorded for sub ("" when none).
func servingAAA(sub *models.Subscriber) (host, realm string) {
	if sub.ServingAAA != nil {
		host = strings.TrimSpace(*sub.ServingAAA)
	}
	if sub.ServingAAARealm != nil {
		realm = strings.TrimSpace(*sub.ServingAAARealm)
	}
	return host, realm
}

// aaaAlreadyRegisteredAnswer is DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED
// carrying the AAA Server on record in 3GPP-AAA-Server-Name, so the
// requesting AAA can redirect (TS 29.273 §8.1.2.1.2 step 5,
// §8.1.2.2.2.2 step 2).
func (h *Handlers) aaaAlreadyRegisteredAnswer(req *diam.Message, sessionID datatype.UTF8String, current string) *diam.Message {
	ans := avputil.ConstructFailureAnswer(req, sessionID, h.originHost, h.originRealm, DiameterErrorIdentityAlreadyRegistered)
	ans.NewAVP(avp3GPPAAAServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.DiameterIdentity(current))
	return ans
}

// setServingAAA records host/realm as the 3GPP AAA Server serving sub and
// replicates it. Failures are logged; the caller's procedure continues.
func (h *Handlers) setServingAAA(ctx context.Context, sub *models.Subscriber, host, realm string) {
	now := time.Now().UTC()
	update := &repository.ServingAAAUpdate{ServingAAA: optString(host), Realm: optString(realm), Timestamp: &now}
	h.applyServingAAA(ctx, sub, update, host)
}

// clearServingAAA removes the 3GPP AAA Server name for sub.
func (h *Handlers) clearServingAAA(ctx context.Context, sub *models.Subscriber, host string) {
	h.applyServingAAA(ctx, sub, &repository.ServingAAAUpdate{}, host)
}

func (h *Handlers) applyServingAAA(ctx context.Context, sub *models.Subscriber, update *repository.ServingAAAUpdate, host string) {
	if err := h.store.UpdateServingAAA(ctx, sub.IMSI, update); err != nil {
		h.log.Warn("swx: serving AAA update failed", zap.String("imsi", sub.IMSI), zap.Error(err))
		return
	}
	h.pub.PublishServingAAA(geored.PayloadServingAAA{
		IMSI: sub.IMSI, ServingAAA: update.ServingAAA, ServingAAARealm: update.Realm, Timestamp: update.Timestamp,
	})
	h.log.Info("swx: serving AAA updated", zap.String("imsi", sub.IMSI),
		zap.String("aaa", host), zap.Bool("cleared", update.ServingAAA == nil))
}

// marServingAAA is the 3GPP AAA Server handling of an authentication request
// (TS 29.273 §8.1.2.1.2):
//
//   - step 5: a different AAA Server on record → DIAMETER_ERROR_IDENTITY_
//     ALREADY_REGISTERED with its name, unless the request carries
//     AAA-Failure-Indication (bit 0), in which case the requester takes over
//     and the old AAA Server is told by RTR NEW_SERVER_ASSIGNED.
//   - step 6: no AAA Server on record → store the requester's name.
//
// check runs before vector generation and returns a rejection answer or nil;
// commit runs after a successful authentication-vector download.
type marServingAAA struct {
	h                 *Handlers
	sub               *models.Subscriber
	reqHost, reqRealm string
	oldHost, oldRealm string
	store, notifyOld  bool
}

func (h *Handlers) newMARServingAAA(sub *models.Subscriber, mar *MAR) *marServingAAA {
	m := &marServingAAA{
		h:        h,
		sub:      sub,
		reqHost:  strings.TrimSpace(string(mar.OriginHost)),
		reqRealm: strings.TrimSpace(string(mar.OriginRealm)),
	}
	m.oldHost, m.oldRealm = servingAAA(sub)
	return m
}

func (m *marServingAAA) check(req *diam.Message, mar *MAR) *diam.Message {
	if m.reqHost == "" {
		return nil
	}
	switch {
	case m.oldHost == "":
		m.store = true
	case strings.EqualFold(m.oldHost, m.reqHost):
		// Same AAA Server: nothing to change.
	case uint32(mar.AAAFailureIndication)&1 != 0:
		m.store, m.notifyOld = true, true
		m.h.log.Info("swx: MAR AAA-Failure-Indication, new 3GPP AAA Server takes over",
			zap.String("imsi", m.sub.IMSI), zap.String("old_aaa", m.oldHost), zap.String("new_aaa", m.reqHost))
	default:
		m.h.log.Warn("swx: MAR rejected, user already served by another 3GPP AAA Server",
			zap.String("imsi", m.sub.IMSI), zap.String("requesting_aaa", m.reqHost), zap.String("registered_aaa", m.oldHost))
		return m.h.aaaAlreadyRegisteredAnswer(req, mar.SessionID, m.oldHost)
	}
	return nil
}

func (m *marServingAAA) commit(ctx context.Context) {
	if !m.store {
		return
	}
	m.h.setServingAAA(ctx, m.sub, m.reqHost, m.reqRealm)
	if m.notifyOld && m.h.peers != nil {
		// "The HSS should attempt to notify the old 3GPP AAA Server about the
		// new server assignment" (TS 29.273 §8.1.2.1.2 step 5).
		go m.h.SendRTR(m.sub.IMSI, m.oldHost, m.oldRealm, RTRReasonNewServerAssigned, "")
	}
}
