package sh

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

// shFeatureListID1 is the Sh feature list of TS 29.329 table 7.1.1 (bit 0
// Notif-Eff, bit 1 Update-Eff, bit 2 Update-Eff-Enhance, bit 3
// Additional-MSISDN).
const shFeatureListID1 = uint32(1)

// featureNotifEff is Notif-Eff, bit 0 of feature list 1, "M" (TS 29.329
// table 7.1.1): "applicable to the UDR/UDA, SNR/SNA and PNR/PNA command
// pairs. It requires support in both the HSS and the AS."
const featureNotifEff = uint32(1 << 0)

// shFeatures is what this HSS supports on Sh: Notif-Eff, for UDR, SNR and
// PUR alike. Notif-Eff has no effect on a PUR, and TS 29.229 §7.2: "If a
// feature does not have an effect on constructing an application message,
// the message is by definition compliant with the feature." A PUR that
// requires it is served, and the PUA lists it like the UDA and SNA (operator,
// Q133, revising Q128). Update-Eff, Update-Eff-Enhance and Additional-MSISDN
// ("O") are not supported: 5011 when required.
var shFeatures = avputil.Features{shFeatureListID1: featureNotifEff}

// notifEffInUse reports whether Notif-Eff is in use for a request: this HSS
// supports it for UDR and SNR, so it is in use when the AS indicates it in
// the request's Supported-Features (TS 29.229 §7.2: "Features that are not
// indicated in the Supported-Features AVPs within a given application
// message shall not be used to construct that message"), 'M' bit set or not.
func notifEffInUse(msg *diam.Message) bool {
	return avputil.OfferedFeatureList(msg, shFeatureListID1)&featureNotifEff != 0
}

// addShSupportedFeatures adds the HSS's Sh feature list to an answer: one
// Supported-Features, Vendor-Id 10415, Feature-List-ID 1, with the
// Feature-List (0 when no feature is supported). TS 29.229 §7.2.1: "within
// an answer application message the AVP shall never have the 'M' bit set".
// avputil.AddSupportedFeatures leaves out an empty list, so this one is
// written here (operator, Q100).
func addShSupportedFeatures(ans *diam.Message, list uint32) {
	ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(shFeatureListID1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(list)),
	}})
}

// withFeatures runs an Sh request handler, supporting the features ours,
// under TS 29.229 §7.2.1, which TS 29.329 §7.1 applies to Sh:
//
//   - "If it does not support all the features indicated in the
//     Supported-Features AVPs with the 'M' bit set, it shall return the
//     answer application message with the Experimental-Result-Code AVP set
//     to DIAMETER_ERROR_FEATURE_UNSUPPORTED and it shall include also
//     Supported-Features AVPs containing lists of all features that it
//     supports": 5011 with Feature-List-ID 1 and the command's Feature-List
//     (operator, Q100).
//   - "If it supports all features indicated in the Supported-Features AVPs
//     within the request message, the answer application message shall
//     include Supported-Features AVPs identifying the complete set of
//     features that it supports": the same Supported-Features, on any answer
//     to a request that has Supported-Features.
//   - "If the request application message does not contain any
//     Supported-Features AVPs, the answer application message shall include
//     either Supported-Features AVPs identifying the complete set of features
//     that it supports or, if it does not support any features, no
//     Supported-Features AVPs shall be present": the list (Notif-Eff), since
//     a feature is supported.
func (h *Handlers) withFeatures(conn diam.Conn, msg *diam.Message, ours avputil.Features, f avputil.HandlerFunc) (*diam.Message, error) {
	list := ours[shFeatureListID1]
	offered := avputil.HasSupportedFeatures(msg)
	if avputil.UnsupportedFeatures(msg, ours) {
		h.log.Warn("sh: request requires a feature this HSS does not support (DIAMETER_ERROR_FEATURE_UNSUPPORTED)",
			zap.Uint32("command", msg.Header.CommandCode), zap.String("origin_host", originHostOf(msg)))
		ans := avputil.ConstructFailureAnswer(msg, sessionIDOf(msg), h.originHost, h.originRealm, DiameterErrorFeatureUnsupported)
		addShSupportedFeatures(ans, list)
		return ans, nil
	}
	ans, err := avputil.CallHandler(conn, msg, h.originHost, h.originRealm, f)
	if ans != nil && (offered || list != 0) && !avputil.HasSupportedFeatures(ans) {
		addShSupportedFeatures(ans, list)
	}
	return ans, err
}

func sessionIDOf(msg *diam.Message) datatype.UTF8String {
	if a, err := msg.FindAVP(avp.SessionID, 0); err == nil && a != nil {
		if s, ok := a.Data.(datatype.UTF8String); ok {
			return s
		}
	}
	return ""
}
