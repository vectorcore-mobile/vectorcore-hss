package cx

import (
	"context"
	"fmt"

	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const cmdPPR = uint32(305)

// SendPPR sends a Push-Profile-Request with sub's current user profile to the
// S-CSCF that stored the current assignment and waits for the PPA (TS 29.228
// §6.2.2, TS 29.229 §6.1.11):
//   - Destination-Host/Realm: Origin-Host/Realm of the SAR that stored the
//     S-CSCF name (table 6.2.2.1);
//   - User-Name: the Private Identity of that SAR, "known to the S-CSCF";
//   - User-Data: the updated profile. Table 6.2.2.1 needs User-Data,
//     SIP-Auth-Data-Item, Charging-Information or
//     Allowed-WAF-WWSF-Identities; this HSS only pushes the profile.
func (h *Handlers) SendPPR(ctx context.Context, sub *models.IMSSubscriber, ifc *models.IFCProfile) (AnswerResult, error) {
	destHost, destRealm, privateID, err := assignmentTarget(sub)
	if err != nil {
		return AnswerResult{}, err
	}
	conn, ok := h.peers.GetConn(destHost)
	if !ok {
		return AnswerResult{}, fmt.Errorf("cx: S-CSCF %s not connected", destHost)
	}

	msg, sid := h.newCxRequest(cmdPPR, "ppr", destHost, destRealm)
	msg.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(privateID))
	msg.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc)))

	res, err := h.exchange(ctx, conn, msg, sid)
	if err != nil {
		h.log.Error("cx: PPR failed", zap.String("msisdn", sub.MSISDN), zap.String("dest_host", destHost), zap.Error(err))
		return res, err
	}
	h.log.Info("cx: PPA", zap.String("msisdn", sub.MSISDN), zap.String("dest_host", destHost), zap.Stringer("result", res))
	return res, nil
}
