package s6a

import (
	"context"
	"encoding/binary"
	"errors"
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

func (h *Handlers) nor(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var req NOR
	if err := msg.Unmarshal(&req); err != nil {
		h.log.Error("s6a: NOR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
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

	if ans, err := h.handleNORPGWIdentity(msg, &req); ans != nil {
		return ans, err
	}

	return avputil.ConstructSuccessAnswer(msg, req.SessionID, h.originHost, h.originRealm, AppIDS6a), nil
}

// handleNORPGWIdentity applies the PDN GW identity part of a NOR (TS 29.272
// §5.2.5.1.3, TS 23.401 §5.3.2.1 step 25 / §5.10.2 step 15): when
// MIP6-Agent-Info is present, the MME dynamically selected this PGW for the
// APN; store it (source s6a_nor) so a later non-3GPP attach or handover uses
// the same PGW. It returns the failure answer to send, or nil to carry on.
//
// TS 29.272 §5.2.5.1.3 checks, in order:
//   - unknown IMSI: DIAMETER_ERROR_USER_UNKNOWN;
//   - Origin-Host is not the MME (or SGSN) registered for the UE:
//     DIAMETER_ERROR_UNKNOWN_SERVING_NODE;
//   - the APN is neither subscribed nor covered by a subscribed wildcard APN
//     (or the Context-Identifier names no subscribed APN):
//     DIAMETER_UNABLE_TO_COMPLY, nothing stored.
//
// The APN is Service-Selection (stored as sent when only the wildcard APN
// matches), or else the APN whose APN-Configuration had this
// Context-Identifier in the ULA. Every stored identity is dynamically
// allocated: the HSS holds no static PGW per APN. A PGW for emergency PDN
// connections (Emergency-Services, no APN) is not stored and is answered
// DIAMETER_UNABLE_TO_COMPLY.
//
// TS 29.272 defines no removal of a PGW identity by NOR (Service-Selection /
// Context-Identifier only accompany a PGW identity), so a NOR without
// MIP6-Agent-Info changes nothing; alert-only NORs take this path too and are
// not checked here. The PGW AVPs are read by code rather than struct tag
// because they are IETF AVPs (vendor 0) that the S6a dictionary lists under
// the 3GPP vendor.
func (h *Handlers) handleNORPGWIdentity(msg *diam.Message, req *NOR) (*diam.Message, error) {
	imsi := string(req.UserName)
	info, hasInfo := avputil.FindMIP6AgentInfo(msg)
	apn := norServiceSelection(msg)
	cid, hasCID := norContextIdentifier(msg)
	if !hasInfo {
		if apn != "" || hasCID {
			h.log.Debug("s6a: NOR APN/Context-Identifier without MIP6-Agent-Info ignored (no PGW identity to store)",
				zap.String("imsi", imsi), zap.String("apn", apn), zap.Uint32("context_identifier", cid))
		}
		return nil, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if errors.Is(err, repository.ErrNotFound) {
		h.log.Warn("s6a: NOR PGW identity for unknown IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUserUnknown), err
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	origin := strings.TrimSpace(string(req.OriginHost))
	if !isRegisteredServingNode(sub, origin) {
		h.log.Warn("s6a: NOR PGW identity from an MME/SGSN not registered for the UE, rejected",
			zap.String("imsi", imsi), zap.String("origin_host", origin),
			zap.String("serving_mme", derefString(sub.ServingMME)), zap.String("serving_sgsn", derefString(sub.ServingSGSN)))
		return avputil.ConstructFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUnknownServingNode), nil
	}

	var how string
	apn, how, err = avputil.ResolvePGWIdentityAPN(ctx, h.store.GetAPNByID, subscriberAPNOrder(sub), apn, cid)
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	if apn == "" {
		h.log.Warn("s6a: NOR PGW identity rejected, APN not in subscription",
			zap.String("imsi", imsi), zap.String("service_selection", norServiceSelection(msg)),
			zap.Uint32("context_identifier", cid), zap.String("reason", how))
		return avputil.ConstructBaseFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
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
		return avputil.ConstructBaseFailureAnswer(msg, req.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	h.log.Info("s6a: NOR stored PGW identity",
		zap.String("imsi", imsi), zap.String("apn", rec.APN),
		zap.String("host", info.Host), zap.String("realm", info.Realm),
		zap.Stringer("ipv4", info.IPv4), zap.Stringer("ipv6", info.IPv6),
		zap.String("apn_match", how), zap.Bool("changed", changed))
	if changed {
		h.pub.PublishPGWIdentityPut(geored.PGWIdentityPayload(imsi, rec))
		h.notifyPGWIdentityChanged(imsi)
	}
	return nil, nil
}

// isRegisteredServingNode reports whether origin is the MME or SGSN currently
// registered in the HSS for sub (Diameter identities compare
// case-insensitively).
func isRegisteredServingNode(sub *models.Subscriber, origin string) bool {
	if origin == "" {
		return false
	}
	for _, node := range []*string{sub.ServingMME, sub.ServingSGSN} {
		if node != nil && strings.EqualFold(strings.TrimSpace(*node), origin) {
			return true
		}
	}
	return false
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// notifyPGWIdentityChanged tells the serving AAA (SWx PPR) that a PGW
// identity it may hand to the ePDG/TWAN has changed.
func (h *Handlers) notifyPGWIdentityChanged(imsi string) {
	if h.onPGWIdentityChanged != nil {
		go h.onPGWIdentityChanged(imsi)
	}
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
