package cx

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const (
	cmdRTR = uint32(304)

	// Reason-Code (TS 29.229 §6.3.17).
	RTRReasonPermanentTermination = 0
	RTRReasonNewServerAssigned    = 1
	RTRReasonServerChange         = 2
	RTRReasonRemoveSCSCF          = 3
)

// ErrNoAssignment means the HSS holds no S-CSCF assignment it can address an
// RTR or PPR to: no S-CSCF name, or no Origin-Host, Origin-Realm or Private
// Identity stored from the SAR (rows from before these were kept get them on
// the next SAR).
var ErrNoAssignment = errors.New("cx: no S-CSCF assignment to address")

// assignmentTarget returns where an RTR or PPR for sub goes and the Private
// Identity it carries (TS 29.228 tables 6.1.3.1, 6.2.2.1).
func assignmentTarget(sub *models.IMSSubscriber) (destHost, destRealm, privateID string, err error) {
	if sub.SCSCF == nil || *sub.SCSCF == "" ||
		sub.SCSCFPeer == nil || *sub.SCSCFPeer == "" ||
		sub.SCSCFRealm == nil || *sub.SCSCFRealm == "" ||
		sub.SCSCFPrivateID == nil || *sub.SCSCFPrivateID == "" {
		return "", "", "", ErrNoAssignment
	}
	return *sub.SCSCFPeer, *sub.SCSCFRealm, *sub.SCSCFPrivateID, nil
}

// SendRTR sends a Registration-Termination-Request for sub to the S-CSCF that
// stored the current assignment and waits for the RTA (TS 29.228 §6.1.3,
// TS 29.229 §6.1.9):
//   - Destination-Host/Realm: Origin-Host/Realm of the SAR that stored the
//     S-CSCF name (table 6.1.3.1; RFC 6733 §6.5 allows Destination-Host in
//     any request, and without it the RTR could reach another S-CSCF);
//   - User-Name: the Private Identity of that SAR, "known to the S-CSCF";
//   - Public-Identity: the subscriber's public identities from its user
//     profile; mandatory with NEW_SERVER_ASSIGNED, sent with every reason;
//   - Deregistration-Reason: reasonCode and, if not empty, reasonInfo.
//
// It does not change the stored registration state.
func (h *Handlers) SendRTR(ctx context.Context, sub *models.IMSSubscriber, ifc *models.IFCProfile, reasonCode int, reasonInfo string) (AnswerResult, error) {
	destHost, destRealm, privateID, err := assignmentTarget(sub)
	if err != nil {
		return AnswerResult{}, err
	}
	publics, err := publicIdentities(ims.BuildCxUserData(sub, ifc, h.mcc, h.mnc))
	if err != nil {
		return AnswerResult{}, err
	}
	if reasonCode == RTRReasonNewServerAssigned && len(publics) == 0 {
		// Table 6.1.3.1: "Public-Identity AVP shall be present if the
		// de-registration reason code is NEW_SERVER_ASSIGNED."
		return AnswerResult{}, fmt.Errorf("cx: RTR NEW_SERVER_ASSIGNED needs a Public-Identity, the profile has none")
	}
	conn, ok := h.peers.GetConn(destHost)
	if !ok {
		return AnswerResult{}, fmt.Errorf("cx: S-CSCF %s not connected", destHost)
	}

	msg, sid := h.newCxRequest(cmdRTR, "rtr", destHost, destRealm)
	msg.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(privateID))
	for _, p := range publics {
		msg.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(p))
	}
	reasonAVPs := []*diam.AVP{
		diam.NewAVP(avpReasonCode, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(reasonCode)),
	}
	if reasonInfo != "" {
		reasonAVPs = append(reasonAVPs,
			diam.NewAVP(avpReasonInfo, avp.Vbit, Vendor3GPP, datatype.UTF8String(reasonInfo)))
	}
	msg.NewAVP(avpDeregistrationReason, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: reasonAVPs})

	res, err := h.exchange(ctx, conn, msg, sid)
	if err != nil {
		h.log.Error("cx: RTR failed", zap.String("msisdn", sub.MSISDN), zap.String("dest_host", destHost), zap.Error(err))
		return res, err
	}
	h.log.Info("cx: RTA", zap.String("msisdn", sub.MSISDN), zap.String("dest_host", destHost),
		zap.Int("reason", reasonCode), zap.Stringer("result", res))
	return res, nil
}

// publicIdentities lists the Identity of every PublicIdentity in a Cx user
// profile (TS 29.228 Annex E: ServiceProfile/PublicIdentity/Identity).
func publicIdentities(userData string) ([]string, error) {
	var p struct {
		ServiceProfiles []struct {
			Publics []struct {
				Identity string `xml:"Identity"`
			} `xml:"PublicIdentity"`
		} `xml:"ServiceProfile"`
	}
	if err := xml.Unmarshal([]byte(userData), &p); err != nil {
		return nil, fmt.Errorf("parse user profile: %w", err)
	}
	var out []string
	for _, sp := range p.ServiceProfiles {
		for _, pi := range sp.Publics {
			if id := strings.TrimSpace(pi.Identity); id != "" {
				out = append(out, id)
			}
		}
	}
	return out, nil
}
