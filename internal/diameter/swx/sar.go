package swx

import (
	"context"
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
	sarRegistration                 = 1
	sarReRegistration               = 2
	sarUnregisteredUser             = 3
	sarUserDeregistration           = 5
	sarAdministrativeDeregistration = 8
	sarAAAUserDataRequest           = 12
	sarPGWUpdate                    = 13
)

func (h *Handlers) SAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var sar SAR
	if err := msg.Unmarshal(&sar); err != nil {
		h.log.Error("swx: SAR unmarshal failed", zap.Error(err))
		return avputil.ConstructFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	imsi := string(sar.UserName)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("swx: SAR unknown IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, DiameterErrorUserUnknown), err
	}
	if err != nil {
		return avputil.ConstructFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	satType := int(sar.ServerAssignmentType)
	h.log.Debug("swx: SAR", zap.String("imsi", imsi), zap.Int("sat", satType))

	if rej, err := h.checkSARServingAAA(ctx, msg, &sar, sub, satType); rej != nil {
		return rej, err
	}
	h.trackServingAAA(ctx, sub, satType, string(sar.OriginHost))

	ans := avputil.ConstructSuccessAnswer(msg, sar.SessionID, h.originHost, h.originRealm, AppIDSWx)
	ans.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))

	switch satType {
	case sarRegistration, sarReRegistration, sarUnregisteredUser, sarAAAUserDataRequest:
		// Return Non-3GPP-User-Data (TS 29.273 §8.1.2.2.1: present for
		// REGISTRATION and AAA_USER_DATA_REQUEST).
		accessStatus := Non3GPPAccessAllowed
		if sub.Enabled != nil && !*sub.Enabled {
			accessStatus = Non3GPPAccessBarred
		}
		ans.NewAVP(avpNon3GPPUserData, avp.Mbit|avp.Vbit, Vendor3GPP,
			h.buildNon3GPPUserData(ctx, sub, accessStatus))
	case sarPGWUpdate:
		// No Non-3GPP-User-Data in the answer for PGW_UPDATE.
		if rej, err := h.storePGWIdentity(ctx, msg, &sar, sub); rej != nil || err != nil {
			if rej == nil {
				rej = avputil.ConstructBaseFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, diam.UnableToComply)
			}
			return rej, err
		}
	case sarUserDeregistration, sarAdministrativeDeregistration:
		// Deregistration — success only, no profile data. Stored PGW
		// identities are kept on purpose: the AAA deregisters when the
		// non-3GPP session ends, which is also what happens after a handover
		// to LTE, where the PDN connection (and its PGW) lives on. They are
		// replaced by the next PGW_UPDATE / S6a NOR for the same APN.
	}

	return ans, nil
}

// storePGWIdentity handles SAR PGW_UPDATE (TS 29.273 §8.1.2.2.2.2): store the
// PDN GW identity (MIP6-Agent-Info) for the APN so the HSS can hand it to the
// MME for a handover attach (TS 23.402 §8.2, TS 29.272 §7.3.35). It returns a
// rejection answer, or nil when the request was handled:
//
//   - the APN is identified by Service-Selection (the APN Id), or else by
//     Context-Identifier (position in the APN-Configuration list);
//   - neither identifies an APN, or the APN is not in the subscription and no
//     wildcard APN ("*") is subscribed → DIAMETER_UNABLE_TO_COMPLY;
//   - with the wildcard APN, the identity is stored for the requested APN.
//
// A PGW_UPDATE for a valid APN without a usable MIP6-Agent-Info stores nothing
// and is answered with success (the spec does not define an HSS error for
// it; the PGW must send it on its first S6b AAR, TS 29.273 §9.1.2.2.1). The
// "static PDN GW subscribed" rule is not applied: this HSS has no static PGW
// in the subscription (apn.pgw_address is not sent to the MME or AAA).
func (h *Handlers) storePGWIdentity(ctx context.Context, msg *diam.Message, sar *SAR, sub *models.Subscriber) (*diam.Message, error) {
	unableToComply := func() *diam.Message {
		return avputil.ConstructBaseFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, diam.UnableToComply)
	}

	apn, how, err := h.resolvePGWUpdateAPN(ctx, sub, sar)
	if err != nil {
		return unableToComply(), err
	}
	if apn == "" {
		h.log.Warn("swx: SAR PGW_UPDATE rejected, APN not in subscription",
			zap.String("imsi", sub.IMSI), zap.String("service_selection", string(sar.ServiceSelection)),
			zap.Uint32("context_identifier", uint32(sar.ContextIdentifier)), zap.String("reason", how))
		return unableToComply(), nil
	}

	info, ok := avputil.FindMIP6AgentInfo(msg)
	if !ok {
		h.log.Warn("swx: SAR PGW_UPDATE without MIP6-Agent-Info, nothing stored",
			zap.String("imsi", sub.IMSI), zap.String("apn", apn))
		return nil, nil
	}

	rec := &models.PGWIdentity{
		SubscriberID:      sub.SubscriberID,
		APN:               apn,
		MIPHomeAgentHost:  optString(info.Host),
		MIPHomeAgentRealm: optString(info.Realm),
		VisitedNetworkID:  optString(string(sar.VisitedNetworkIdentifier)),
		Source:            models.PGWIdentitySourceSWxPGWUpdate,
	}
	if info.IPv4 != nil {
		rec.MIPHomeAgentIPv4 = optString(info.IPv4.String())
	}
	if info.IPv6 != nil {
		rec.MIPHomeAgentIPv6 = optString(info.IPv6.String())
	}
	if sar.ContextIdentifier != 0 {
		cid := uint32(sar.ContextIdentifier)
		rec.ContextIdentifier = &cid
	}
	// A lookup error only means the MME may get one IDR too many.
	prev, _ := h.store.GetPGWIdentity(ctx, sub.SubscriberID, apn)
	changed := prev == nil || !prev.SameIdentity(rec)

	if err := h.store.UpsertPGWIdentity(ctx, rec); err != nil {
		h.log.Error("swx: SAR PGW_UPDATE store failed", zap.String("imsi", sub.IMSI), zap.String("apn", apn), zap.Error(err))
		return unableToComply(), err
	}
	h.log.Info("swx: SAR PGW_UPDATE stored PGW identity",
		zap.String("imsi", sub.IMSI), zap.String("apn", rec.APN),
		zap.String("host", info.Host), zap.String("realm", info.Realm),
		zap.Stringer("ipv4", info.IPv4), zap.Stringer("ipv6", info.IPv6),
		zap.String("apn_match", how), zap.Bool("changed", changed))
	if changed {
		h.pub.PublishPGWIdentityPut(geored.PGWIdentityPayload(sub.IMSI, rec))
	}

	// The MME must learn the PGW now serving the APN, so a later handover
	// attach / PDN connection with request type "handover" on LTE goes to it
	// (TS 23.402 §8.2, TS 29.272 §5.2.2.1 IDR). Only on change: every Wi-Fi
	// attach re-sends PGW_UPDATE for the same PGW.
	if changed && h.onPGWIdentityChanged != nil {
		go h.onPGWIdentityChanged(sub.IMSI)
	}
	return nil, nil
}

// wildcardAPN is the wildcard APN Network Identifier (TS 23.003 §9.2).
const wildcardAPN = "*"

// resolvePGWUpdateAPN returns the APN a PGW_UPDATE applies to and how it was
// matched ("subscribed", "wildcard", "context_identifier"), or "" with the
// reason when the request identifies no subscribed APN.
func (h *Handlers) resolvePGWUpdateAPN(ctx context.Context, sub *models.Subscriber, sar *SAR) (string, string, error) {
	type entry struct {
		cid  uint32
		name string
	}
	var subscribed []entry
	for i, idStr := range subscriberAPNOrder(sub) {
		id, err := strconv.Atoi(strings.TrimSpace(idStr))
		if err != nil || id <= 0 {
			continue
		}
		a, err := h.store.GetAPNByID(ctx, id)
		if err == repository.ErrNotFound {
			continue
		}
		if err != nil {
			return "", "", err
		}
		subscribed = append(subscribed, entry{cid: uint32(i + 1), name: strings.TrimSpace(a.APN)})
	}

	if req := strings.TrimSpace(string(sar.ServiceSelection)); req != "" {
		key := models.PGWIdentityAPNKey(req)
		wildcard := false
		for _, e := range subscribed {
			if models.PGWIdentityAPNKey(e.name) == key {
				return req, "subscribed", nil
			}
			wildcard = wildcard || e.name == wildcardAPN
		}
		if wildcard {
			return req, "wildcard", nil
		}
		return "", "apn_not_subscribed", nil
	}

	if cid := uint32(sar.ContextIdentifier); cid != 0 {
		for _, e := range subscribed {
			if e.cid == cid && e.name != wildcardAPN {
				return e.name, "context_identifier", nil
			}
		}
		return "", "context_identifier_unknown", nil
	}
	return "", "no_apn_in_request", nil
}

// trackServingAAA applies SAR deregistration: USER_DEREGISTRATION /
// ADMINISTRATIVE_DEREGISTRATION remove the 3GPP AAA Server name (TS 29.273
// §8.1.2.2.2.2 step 3). checkSARServingAAA has already verified that the
// request comes from the AAA Server on record. The name itself is stored at
// authentication (MAR, see marServingAAA). Stored PGW identities are not
// touched.
func (h *Handlers) trackServingAAA(ctx context.Context, sub *models.Subscriber, satType int, originHost string) {
	if satType == sarUserDeregistration || satType == sarAdministrativeDeregistration {
		h.clearServingAAA(ctx, sub, strings.TrimSpace(originHost))
	}
}

func optString(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}
