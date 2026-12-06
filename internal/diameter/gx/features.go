package gx

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// Gx Feature-List-ID 1 (TS 29.212 table 5.4.1.1).
const (
	FeatureRel8                        = uint32(1) << 0
	FeatureRel9                        = uint32(1) << 1
	FeatureRel10                       = uint32(1) << 3
	FeaturePCSCFRestorationEnhancement = uint32(1) << 24

	// pcrfFeatureList1 is what this PCRF supports in Feature-List-ID 1:
	// the release features it already announced, and P-CSCF Restoration
	// Enhancement (TS 29.212 §4.5.18a).
	pcrfFeatureList1 = FeatureRel8 | FeatureRel9 | FeatureRel10 | FeaturePCSCFRestorationEnhancement
)

// OfferedFeatures returns the Feature-List of each 3GPP Supported-Features
// AVP in msg, by Feature-List-ID (TS 29.229 §6.3.29).
func OfferedFeatures(msg *diam.Message) map[uint32]uint32 {
	out := map[uint32]uint32{}
	for _, a := range msg.AVP {
		if a.Code != avp.SupportedFeatures {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		var vendor, id, list uint32
		var haveID bool
		for _, c := range g.AVP {
			v, ok := c.Data.(datatype.Unsigned32)
			if !ok {
				continue
			}
			switch c.Code {
			case avp.VendorID:
				vendor = uint32(v)
			case avp.FeatureListID:
				id, haveID = uint32(v), true
			case avp.FeatureList:
				list = uint32(v)
			}
		}
		if vendor == Vendor3GPP && haveID {
			out[id] |= list
		}
	}
	return out
}

// negotiatedFeatures applies TS 29.212 §5.4.1 to the initial CCR: with no
// Supported-Features in the CCR the CCA carries none; otherwise it carries,
// 'M' bit cleared, only the features both PCEF and PCRF support. This PCRF
// supports features of Feature-List-ID 1 only.
func negotiatedFeatures(offered map[uint32]uint32) (list1 uint32, avps []*diam.AVP) {
	common := offered[1] & pcrfFeatureList1
	if common == 0 {
		return 0, nil
	}
	return common, []*diam.AVP{diam.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(common)),
	}})}
}
