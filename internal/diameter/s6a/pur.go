package s6a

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
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func (h *Handlers) pur(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var pur PUR
	if err := msg.Unmarshal(&pur); err != nil {
		h.log.Error("s6a: PUR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	imsi := string(pur.UserName)
	ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
	defer cancel()

	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		return avputil.ConstructFailureAnswer(msg, pur.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUserUnknown), err
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, pur.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	// TS 29.272 §5.2.1.3.3: "compare the received identity in the Origin-Host
	// with the stored MME-Identity and with the stored SGSN-Identity"; "UE
	// purged in MME" is set only when it matches the stored MME-identity. A
	// PUR from a previous MME leaves the current registration, here and on the
	// GeoRed peers.
	var puaFlags uint32
	if sub.ServingMME != nil && strings.EqualFold(*sub.ServingMME, string(pur.OriginHost)) {
		// TS 29.272 §5.2.1.3.3: on a match "the HSS shall set the PUA flag
		// "freeze M-TMSI"", otherwise it "shall clear" it.
		puaFlags |= PUAFlagFreezeMTMSI

		// The time of the purge is stored and replicated, so that an older
		// entry of a GeoRed peer does not bring the MME back.
		ts := time.Now().UTC()
		smsRegistered := false
		if err := h.store.UpdateServingMME(ctx, imsi, &repository.ServingMMEUpdate{
			Timestamp:           &ts,
			MMERegisteredForSMS: &smsRegistered,
		}); err != nil {
			h.log.Error("s6a: PUR clear serving MME failed", zap.String("imsi", imsi), zap.Error(err))
		} else {
			h.pub.PublishServingMME(geored.PayloadServingMME{IMSI: imsi, Timestamp: &ts, MMERegisteredForSMS: &smsRegistered})
		}
	} else {
		h.log.Info("s6a: PUR not from the serving MME, registration kept",
			zap.String("imsi", imsi), zap.String("origin_host", string(pur.OriginHost)))
	}

	h.log.Debug("s6a: PUR success", zap.String("imsi", imsi))
	ans := avputil.ConstructSuccessAnswer(msg, pur.SessionID, h.originHost, h.originRealm, AppIDS6a)
	ans.NewAVP(avp.PUAFlags, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(puaFlags))
	return ans, nil
}
