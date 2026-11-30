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

	h.trackServingAAA(ctx, sub, satType, string(sar.OriginHost), string(sar.OriginRealm))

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
		if err := h.storePGWIdentity(ctx, msg, &sar, sub); err != nil {
			return avputil.ConstructFailureAnswer(msg, sar.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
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

// storePGWIdentity handles SAR PGW_UPDATE (TS 29.273 §8.1.2.2): store the PDN
// GW identity (MIP6-Agent-Info) for the APN (Service-Selection) so the HSS can
// hand it to the MME for a handover attach (TS 23.402 §8.2, TS 29.272 §7.3.35).
// A request without Service-Selection or a usable MIP6-Agent-Info is answered
// with success and stores nothing, so a malformed update never fails the
// non-3GPP attach.
func (h *Handlers) storePGWIdentity(ctx context.Context, msg *diam.Message, sar *SAR, sub *models.Subscriber) error {
	apn := strings.TrimSpace(string(sar.ServiceSelection))
	info, ok := avputil.FindMIP6AgentInfo(msg)
	if apn == "" || !ok {
		h.log.Warn("swx: SAR PGW_UPDATE without Service-Selection or MIP6-Agent-Info, nothing stored",
			zap.String("imsi", sub.IMSI), zap.String("apn", apn), zap.Bool("mip6_agent_info", ok))
		return nil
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
		return err
	}
	h.log.Info("swx: SAR PGW_UPDATE stored PGW identity",
		zap.String("imsi", sub.IMSI), zap.String("apn", rec.APN),
		zap.String("host", info.Host), zap.String("realm", info.Realm),
		zap.Stringer("ipv4", info.IPv4), zap.Stringer("ipv6", info.IPv6),
		zap.Bool("changed", changed))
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
	return nil
}

// trackServingAAA records the 3GPP AAA Server serving the subscriber, the
// destination of SWx PPR (TS 29.273 §8.1.2.2.2 / §8.1.2.3). TS 29.273 stores
// it on REGISTRATION; it is also taken from RE_REGISTRATION,
// AAA_USER_DATA_REQUEST and PGW_UPDATE because some AAA servers (including
// vectorcore-aaa) never send REGISTRATION, and any of these proves the user is
// served by that AAA. Deregistration clears it, but only when it comes from
// the AAA on record, so a late deregistration from a previous AAA cannot erase
// the current one. Failures are logged and do not fail the SAR.
func (h *Handlers) trackServingAAA(ctx context.Context, sub *models.Subscriber, satType int, originHost, originRealm string) {
	originHost = strings.TrimSpace(originHost)
	if originHost == "" {
		return
	}
	current := ""
	if sub.ServingAAA != nil {
		current = *sub.ServingAAA
	}

	var update *repository.ServingAAAUpdate
	switch satType {
	case sarRegistration, sarReRegistration, sarAAAUserDataRequest, sarPGWUpdate:
		currentRealm := ""
		if sub.ServingAAARealm != nil {
			currentRealm = *sub.ServingAAARealm
		}
		if strings.EqualFold(current, originHost) && strings.EqualFold(currentRealm, originRealm) {
			return
		}
		now := time.Now().UTC()
		update = &repository.ServingAAAUpdate{ServingAAA: optString(originHost), Realm: optString(originRealm), Timestamp: &now}
	case sarUserDeregistration, sarAdministrativeDeregistration:
		if current == "" || !strings.EqualFold(current, originHost) {
			return
		}
		update = &repository.ServingAAAUpdate{}
	default:
		return
	}

	if err := h.store.UpdateServingAAA(ctx, sub.IMSI, update); err != nil {
		h.log.Warn("swx: serving AAA update failed", zap.String("imsi", sub.IMSI), zap.Error(err))
		return
	}
	h.pub.PublishServingAAA(geored.PayloadServingAAA{
		IMSI: sub.IMSI, ServingAAA: update.ServingAAA, ServingAAARealm: update.Realm, Timestamp: update.Timestamp,
	})
	h.log.Info("swx: serving AAA updated", zap.String("imsi", sub.IMSI),
		zap.String("aaa", originHost), zap.Bool("cleared", update.ServingAAA == nil))
}

func optString(s string) *string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	return &s
}
