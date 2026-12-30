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
		update := repository.ServingMMEUpdate{
			Timestamp:           &ts,
			MMERegisteredForSMS: &smsRegistered,
		}
		// Same clause: "store the received last known MME location
		// information of the purged UE".
		setPurgeLocation(&update, &pur.EPSLocation.MME, ts)
		if err := h.store.UpdateServingMME(ctx, imsi, &update); err != nil {
			h.log.Error("s6a: PUR clear serving MME failed", zap.String("imsi", imsi), zap.Error(err))
		} else {
			h.pub.PublishServingMME(geored.PayloadServingMME{IMSI: imsi, Timestamp: &ts, MMERegisteredForSMS: &smsRegistered,
				MCC: update.MCC, MNC: update.MNC, TAC: update.TAC, ENodeBID: update.ENodeBID, CellID: update.CellID,
				ECI: update.ECI, LocationTimestamp: update.LocationTimestamp})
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

// maxLocationAge is the highest AgeOfLocationInformation (TS 29.002 §17.7.8:
// INTEGER (0..32767)), in minutes.
const maxLocationAge = 32767

// setPurgeLocation sets the location of u from loc, if loc has one. Its cell
// and tracking area are coded as in TS 29.118 §9.4.3a (TS 29.274 §8.21.5) and
// §9.4.21a (TS 24.301 §9.9.3.32), the coding of the fields of the
// User-Location-Info that parseULI reads. A value that cannot be read is left
// out.
func setPurgeLocation(u *repository.ServingMMEUpdate, loc *MMELocationInformation, now time.Time) {
	uli := []byte{0}
	if len(loc.TAI) == 5 {
		uli[0] |= 0x08
		uli = append(uli, loc.TAI...)
	}
	if len(loc.ECGI) == 7 {
		uli[0] |= 0x10
		uli = append(uli, loc.ECGI...)
	}
	f, ok := parseULI(uli)
	// A digit that is not decimal (TS 24.301 §9.9.3.32: "treat the TAI as
	// deleted") makes the MCC or MNC longer.
	if !ok || len(f.MCC) != 3 || len(f.MNC) < 2 || len(f.MNC) > 3 {
		return
	}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	u.MCC, u.MNC, u.TAC = &f.MCC, &f.MNC, opt(f.TAC)
	u.ENodeBID, u.CellID, u.ECI = opt(f.ENodeBID), opt(f.CellID), opt(f.ECI)
	// TS 29.272 §7.3.126: "the elapsed time in minutes since the last network
	// contact of the user equipment".
	at := now.Add(-time.Duration(min(uint32(loc.Age), maxLocationAge)) * time.Minute)
	u.LocationTimestamp = &at
}
