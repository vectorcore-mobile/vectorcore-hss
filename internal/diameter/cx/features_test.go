package cx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func featureAVP(flags uint8, vendor, id, list uint32) *diam.AVP {
	return diam.NewAVP(avp.SupportedFeatures, flags|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor)),
		diam.NewAVP(avpFeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(id)),
		diam.NewAVP(avpFeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(list)),
	}})
}

// TS 29.229 §7.2.1: a request whose Supported-Features with the 'M' bit set
// names a feature the HSS does not support gets
// DIAMETER_ERROR_FEATURE_UNSUPPORTED with all the features the HSS supports.
// The handler does nothing else: no store is touched.
func TestCxUnsupportedMandatoryFeature(t *testing.T) {
	loadCxTestDict(t)
	h := newCxTestHandlers(&cxStore{})
	requests := map[string]func() *diam.Message{
		"UAR": func() *diam.Message {
			return newUARRequest("001010000000001@ims.example.net", "sip:+15550000001@ims.example.net")
		},
		"SAR": func() *diam.Message { return newSARRequest(scscfA, SATRegistration) },
		"LIR": func() *diam.Message { return newLIRRequest("tel:+15550000001") },
		"MAR": func() *diam.Message { return newMARRequest(scscfA, "scscf.example.net", false) },
	}
	run := map[string]func(diam.Conn, *diam.Message) (*diam.Message, error){
		"UAR": h.UAR, "SAR": h.SAR, "LIR": h.LIR, "MAR": h.MAR,
	}
	for _, tc := range []struct {
		name string
		sf   *diam.AVP
	}{
		{"SiFC", featureAVP(avp.Mbit, Vendor3GPP, 1, 1<<0)},
		{"AliasInd", featureAVP(avp.Mbit, Vendor3GPP, 1, 1<<1|1<<3)},
		{"list 2", featureAVP(avp.Mbit, Vendor3GPP, 2, 1)},
		{"other vendor", featureAVP(avp.Mbit, 99999, 1, 1<<3)},
	} {
		for cmd, build := range requests {
			req := build()
			req.AddAVP(tc.sf)
			ans, err := run[cmd](nil, wire(t, req))
			if err != nil {
				t.Fatalf("%s %s: %v", tc.name, cmd, err)
			}
			ans = wire(t, ans)
			requireExperimentalResult(t, ans, avputil.DiameterErrorFeatureUnsupported)
			requireSupportedFeatures(t, ans)
		}
	}
}

// Features we support, and any feature without the 'M' bit, are no reason to
// refuse; the answer carries our features (TS 29.229 §7.2.1).
func TestCxSupportedFeaturesInEveryAnswer(t *testing.T) {
	for _, sf := range []*diam.AVP{
		nil,
		featureAVP(avp.Mbit, Vendor3GPP, 1, 1<<2|1<<3),
		featureAVP(0, Vendor3GPP, 1, 1<<0|1<<1),
		featureAVP(0, 99999, 7, 1),
	} {
		store := &cxStore{sub: &models.IMSSubscriber{MSISDN: "15550000001", SCSCF: strp(scscfA)}}
		h := newCxTestHandlers(store)
		req := newLIRRequest("tel:+15550000001")
		if sf != nil {
			req.AddAVP(sf)
		}
		ans, err := h.LIR(nil, wire(t, req))
		if err != nil {
			t.Fatal(err)
		}
		ans = wire(t, ans)
		requireResultCodeSuccess(t, ans)
		requireSupportedFeatures(t, ans)
	}
}
