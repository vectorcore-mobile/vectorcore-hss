package sh

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

// shFeatureListID1 is the Sh feature list of TS 29.329 table 7.1.1 (bit 0
// Notif-Eff, bit 1 Update-Eff, bit 2 Update-Eff-Enhance).
const shFeatureListID1 = uint32(1)

// shFeatures is what this HSS supports on Sh: none of the table 7.1.1
// features yet (Notif-Eff comes with SH-3b).
var shFeatures = avputil.Features{shFeatureListID1: 0}

// addShSupportedFeatures adds the HSS's Sh feature list to an answer: one
// Supported-Features, Vendor-Id 10415, Feature-List-ID 1, with the
// Feature-List (0 while no feature is supported). TS 29.229 §7.2.1: "within
// an answer application message the AVP shall never have the 'M' bit set".
// avputil.AddSupportedFeatures leaves out an empty list, so this one is
// written here (operator, Q100).
func addShSupportedFeatures(ans *diam.Message) {
	ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(shFeatureListID1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(shFeatures[shFeatureListID1])),
	}})
}

// withFeatures runs an Sh request handler (UDR now; PUR and SNR as they come)
// under TS 29.229 §7.2.1, which TS 29.329 §7.1 applies to Sh:
//
//   - "If it does not support all the features indicated in the
//     Supported-Features AVPs with the 'M' bit set, it shall return the
//     answer application message with the Experimental-Result-Code AVP set
//     to DIAMETER_ERROR_FEATURE_UNSUPPORTED and it shall include also
//     Supported-Features AVPs containing lists of all features that it
//     supports": 5011 with Feature-List-ID 1, Feature-List 0 (operator,
//     Q100: the list of all features supported, which is empty).
//   - "If it supports all features indicated in the Supported-Features AVPs
//     within the request message, the answer application message shall
//     include Supported-Features AVPs identifying the complete set of
//     features that it supports": the same Supported-Features, on any answer
//     to a request that has Supported-Features.
//   - "If the request application message does not contain any
//     Supported-Features AVPs, the answer ... if it does not support any
//     features, no Supported-Features AVPs shall be present": none.
func (h *Handlers) withFeatures(conn diam.Conn, msg *diam.Message, f avputil.HandlerFunc) (*diam.Message, error) {
	offered := avputil.HasSupportedFeatures(msg)
	if avputil.UnsupportedFeatures(msg, shFeatures) {
		h.log.Warn("sh: request requires a feature this HSS does not support (DIAMETER_ERROR_FEATURE_UNSUPPORTED)",
			zap.Uint32("command", msg.Header.CommandCode), zap.String("origin_host", originHostOf(msg)))
		ans := avputil.ConstructFailureAnswer(msg, sessionIDOf(msg), h.originHost, h.originRealm, DiameterErrorFeatureUnsupported)
		addShSupportedFeatures(ans)
		return ans, nil
	}
	ans, err := avputil.CallHandler(conn, msg, h.originHost, h.originRealm, f)
	if ans != nil && offered && !avputil.HasSupportedFeatures(ans) {
		addShSupportedFeatures(ans)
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
