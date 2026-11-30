package s6a

import (
	"context"
	"encoding/binary"
	"errors"
	"strconv"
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

const (
	ratTypeUTRAN = datatype.Unsigned32(1000)
	ratTypeGERAN = datatype.Unsigned32(1001)
)

type NOR struct {
	SessionID                 datatype.UTF8String       `avp:"Session-Id"`
	OriginHost                datatype.DiameterIdentity `avp:"Origin-Host,omitempty"`
	OriginRealm               datatype.DiameterIdentity `avp:"Origin-Realm,omitempty"`
	UserName                  datatype.UTF8String       `avp:"User-Name,omitempty"`
	AlertReason               datatype.Enumerated       `avp:"Alert-Reason,omitempty"`
	NORFlags                  datatype.Unsigned32       `avp:"NOR-Flags,omitempty"`
	MaximumUEAvailabilityTime datatype.Time             `avp:"Maximum-UE-Availability-Time,omitempty"`
}

func (h *Handlers) NOR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var req NOR
	if err := msg.Unmarshal(&req); err != nil {
		h.log.Error("s6a: NOR unmarshal failed", zap.Error(err))
		return avputil.ConstructFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	h.log.Info("s6a: NOR received",
		zap.String("imsi", string(req.UserName)),
		zap.String("peer", string(req.OriginHost)),
		zap.Int32("alert_reason", int32(req.AlertReason)),
		zap.Uint32("nor_flags", uint32(req.NORFlags)),
		zap.Time("maximum_ue_availability_time", time.Time(req.MaximumUEAvailabilityTime)),
	)

	if h.onSubscriberReady != nil && string(req.UserName) != "" {
		if trigger, ok := alertTriggerFromReason(int32(req.AlertReason)); ok {
			go h.onSubscriberReady(string(req.UserName), trigger, timePtr(req.MaximumUEAvailabilityTime))
		}
	}

	if code, err := h.handleNORPGWIdentity(msg, string(req.UserName)); err != nil {
		return avputil.ConstructFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, code), err
	}

	return avputil.ConstructSuccessAnswer(msg, req.SessionID, h.originHost, h.originRealm, AppIDS6a), nil
}

// handleNORPGWIdentity applies the PDN GW identity part of a NOR (TS 29.272
// §5.2.5.1, TS 23.401 §5.3.2.1 / §5.10.3):
//
//   - MIP6-Agent-Info present: the MME dynamically selected this PGW for the
//     APN; store it (source s6a_nor) so a later non-3GPP attach or handover
//     uses the same PGW.
//   - MIP6-Agent-Info absent, APN or Context-Identifier present: the PDN
//     connection was released; delete the stored identity, but only one the
//     MME itself reported. An identity from SWx PGW_UPDATE means the PDN
//     connection has since moved to non-3GPP access, so a late NOR from the
//     old access must not remove it.
//
// The APN is Service-Selection, or else the APN whose APN-Configuration had
// this Context-Identifier in the ULA (subscriberAPNOrder). A NOR with none of
// these AVPs (e.g. alert-only) is left alone. The PGW AVPs are read by code
// rather than struct tag because they are IETF AVPs (vendor 0) that the S6a
// dictionary lists under the 3GPP vendor.
func (h *Handlers) handleNORPGWIdentity(msg *diam.Message, imsi string) (uint32, error) {
	info, hasInfo := avputil.FindMIP6AgentInfo(msg)
	apn := norServiceSelection(msg)
	cid, hasCID := norContextIdentifier(msg)
	if !hasInfo && apn == "" && !hasCID {
		return 0, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if errors.Is(err, repository.ErrNotFound) {
		h.log.Warn("s6a: NOR PGW identity for unknown IMSI", zap.String("imsi", imsi))
		return avputil.DiameterErrorUserUnknown, err
	}
	if err != nil {
		return diam.UnableToComply, err
	}

	if apn == "" {
		apn = h.apnForContextIdentifier(ctx, sub, cid)
		if apn == "" {
			h.log.Warn("s6a: NOR PGW identity: Context-Identifier matches no subscribed APN, ignored",
				zap.String("imsi", imsi), zap.Uint32("context_identifier", cid))
			return 0, nil
		}
	}

	if !hasInfo {
		return h.deleteNORPGWIdentity(ctx, sub, apn)
	}

	rec := &models.PGWIdentity{
		SubscriberID:      sub.SubscriberID,
		APN:               apn,
		MIPHomeAgentHost:  optString(info.Host),
		MIPHomeAgentRealm: optString(info.Realm),
		VisitedNetworkID:  optString(norVisitedNetworkIdentifier(msg)),
		Source:            models.PGWIdentitySourceS6aNOR,
	}
	if info.IPv4 != nil {
		rec.MIPHomeAgentIPv4 = optString(info.IPv4.String())
	}
	if info.IPv6 != nil {
		rec.MIPHomeAgentIPv6 = optString(info.IPv6.String())
	}
	if hasCID {
		rec.ContextIdentifier = &cid
	}
	// A lookup error only means the AAA may get one PPR too many.
	prev, _ := h.store.GetPGWIdentity(ctx, sub.SubscriberID, apn)
	changed := prev == nil || !prev.SameIdentity(rec)
	if err := h.store.UpsertPGWIdentity(ctx, rec); err != nil {
		h.log.Error("s6a: NOR PGW identity store failed", zap.String("imsi", imsi), zap.String("apn", apn), zap.Error(err))
		return diam.UnableToComply, err
	}
	h.log.Info("s6a: NOR stored PGW identity",
		zap.String("imsi", imsi), zap.String("apn", rec.APN),
		zap.String("host", info.Host), zap.String("realm", info.Realm),
		zap.Stringer("ipv4", info.IPv4), zap.Stringer("ipv6", info.IPv6),
		zap.Bool("changed", changed))
	if changed {
		h.pub.PublishPGWIdentityPut(geored.PGWIdentityPayload(imsi, rec))
		h.notifyPGWIdentityChanged(imsi)
	}
	return 0, nil
}

// notifyPGWIdentityChanged tells the serving AAA (SWx PPR) that a PGW
// identity it may hand to the ePDG/TWAN has changed.
func (h *Handlers) notifyPGWIdentityChanged(imsi string) {
	if h.onPGWIdentityChanged != nil {
		go h.onPGWIdentityChanged(imsi)
	}
}

func (h *Handlers) deleteNORPGWIdentity(ctx context.Context, sub *models.Subscriber, apn string) (uint32, error) {
	existing, err := h.store.GetPGWIdentity(ctx, sub.SubscriberID, apn)
	if errors.Is(err, repository.ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return diam.UnableToComply, err
	}
	if existing.Source != models.PGWIdentitySourceS6aNOR {
		h.log.Info("s6a: NOR PGW identity removal ignored, identity was set by non-3GPP access",
			zap.String("imsi", sub.IMSI), zap.String("apn", existing.APN), zap.String("source", existing.Source))
		return 0, nil
	}
	if err := h.store.DeletePGWIdentity(ctx, sub.SubscriberID, apn); err != nil {
		h.log.Error("s6a: NOR PGW identity delete failed", zap.String("imsi", sub.IMSI), zap.String("apn", apn), zap.Error(err))
		return diam.UnableToComply, err
	}
	h.log.Info("s6a: NOR removed PGW identity", zap.String("imsi", sub.IMSI), zap.String("apn", existing.APN))
	h.pub.PublishPGWIdentityDel(sub.IMSI, existing.APN)
	h.notifyPGWIdentityChanged(sub.IMSI)
	return 0, nil
}

// apnForContextIdentifier maps a Context-Identifier from the ULA back to the
// APN name, or "" when it matches no subscribed APN.
func (h *Handlers) apnForContextIdentifier(ctx context.Context, sub *models.Subscriber, cid uint32) string {
	ordered := subscriberAPNOrder(sub)
	if cid == 0 || int(cid) > len(ordered) {
		return ""
	}
	apnID, err := strconv.Atoi(strings.TrimSpace(ordered[cid-1]))
	if err != nil {
		return ""
	}
	a, err := h.store.GetAPNByID(ctx, apnID)
	if err != nil {
		return ""
	}
	return a.APN
}

// findNORAVP returns the first top-level AVP with the given code whose vendor
// is one of vendors.
func findNORAVP(msg *diam.Message, code uint32, vendors ...uint32) *diam.AVP {
	for _, a := range msg.AVP {
		if a.Code != code {
			continue
		}
		for _, v := range vendors {
			if a.VendorID == v {
				return a
			}
		}
	}
	return nil
}

// norServiceSelection reads Service-Selection (IETF AVP 493, vendor 0; a
// 3GPP-vendor copy is accepted too).
func norServiceSelection(msg *diam.Message) string {
	a := findNORAVP(msg, avp.ServiceSelection, 0, Vendor3GPP)
	if a == nil || a.Data == nil {
		return ""
	}
	return strings.TrimSpace(string(a.Data.Serialize()))
}

func norContextIdentifier(msg *diam.Message) (uint32, bool) {
	a := findNORAVP(msg, avp.ContextIdentifier, Vendor3GPP)
	if a == nil || a.Data == nil {
		return 0, false
	}
	if v, ok := a.Data.(datatype.Unsigned32); ok {
		return uint32(v), true
	}
	if b := a.Data.Serialize(); len(b) == 4 {
		return binary.BigEndian.Uint32(b), true
	}
	return 0, false
}

func norVisitedNetworkIdentifier(msg *diam.Message) string {
	a := findNORAVP(msg, avp.VisitedNetworkIdentifier, Vendor3GPP)
	if a == nil || a.Data == nil {
		return ""
	}
	return string(a.Data.Serialize())
}

func optString(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}

func alertTriggerFromReason(reason int32) (AlertTrigger, bool) {
	switch reason {
	case AlertReasonUEPresent:
		return AlertTriggerUserAvailable, true
	case AlertReasonUEMemoryAvailable:
		return AlertTriggerMemoryAvailable, true
	default:
		return "", false
	}
}

func timePtr(v datatype.Time) *time.Time {
	t := time.Time(v)
	if t.IsZero() {
		return nil
	}
	return &t
}
