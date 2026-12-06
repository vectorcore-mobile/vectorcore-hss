package cx

import (
	"context"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// HSS-based P-CSCF restoration (TS 23.380 §5.4.2.1; TS 29.228 §6.1.2.1).
// Only the S6a serving MME is used. An SGSN counts as a node that does not
// support it, and the WLAN path (TS 23.380 §5.6.2.2) is not supported.

const (
	avpSARFlags        = uint32(655) // TS 29.229 §6.3.63
	avpFeatureListID   = uint32(629) // TS 29.229 §6.3.30
	avpFeatureList     = uint32(630) // TS 29.229 §6.3.31
	sarFlagRestoration = uint32(1 << 0)

	// featureListID1 and featurePCSCFRestoration: Feature-List-ID 1, bit 3
	// P-CSCF-Restoration-mechanism (TS 29.229 table 7.1.1), the only Cx
	// feature this HSS implements.
	featureListID1          = uint32(1)
	featurePCSCFRestoration = uint32(1 << 3)
)

// PCSCFRestorer is the S6a side of HSS-based P-CSCF restoration.
type PCSCFRestorer interface {
	// PCSCFRestorationSupported reports whether a serving node of the user
	// indicated support in its ULR (TS 23.380 §5.4.2.3).
	PCSCFRestorationSupported(ctx context.Context, imsi string) (bool, error)
	// RequestPCSCFRestoration sends the P-CSCF restoration indication in an
	// IDR to the serving node (TS 29.272 §5.2.2.1.2).
	RequestPCSCFRestoration(imsi string)
}

// WithPCSCFRestorer sets the S6a side of HSS-based P-CSCF restoration.
// Without one, no serving node supports it.
func (h *Handlers) WithPCSCFRestorer(r PCSCFRestorer) { h.restorer = r }

// sarRestoration reports the P-CSCF Restoration Indication, SAR-Flags bit 0
// (TS 29.229 §6.3.63).
func sarRestoration(msg *diam.Message) bool {
	for _, a := range msg.AVP {
		if a.Code != avpSARFlags || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.Unsigned32); ok {
			return uint32(v)&sarFlagRestoration != 0
		}
	}
	return false
}

// restorationSupported is the check of TS 29.228 §6.1.2.1: "whether at least
// one of the serving node(s) for corresponding user support this feature".
func (h *Handlers) restorationSupported(ctx context.Context, imsi string) (bool, error) {
	if h.restorer == nil || imsi == "" {
		return false, nil
	}
	return h.restorer.PCSCFRestorationSupported(ctx, imsi)
}

// addSupportedFeatures adds the features this HSS supports to a Cx answer:
// TS 29.229 §7.2.1, "the answer application message shall include
// Supported-Features AVPs identifying the complete set of features that it
// supports", with the 'M' bit never set in an answer.
func addSupportedFeatures(ans *diam.Message) {
	ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avpFeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(featureListID1)),
		diam.NewAVP(avpFeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(featurePCSCFRestoration)),
	}})
}
