package s6a

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

func ulrWithFeatures(t *testing.T, flags uint8, id, bits uint32) *diam.Message {
	t.Helper()
	req := buildSMSAwareULR(t, restorationIMSI, "", false)
	req.NewAVP(avp.SupportedFeatures, flags|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(id)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(bits)),
	}})
	return decodeMessageForTest(t, req)
}

// requireS6aFeatures checks the answer lists exactly the HSS's features:
// Feature-List-ID 2, SMS in MME and P-CSCF Restoration, 'M' bit clear (TS
// 29.229 §7.2.1).
func requireS6aFeatures(t *testing.T, ans *diam.Message) {
	t.Helper()
	var n int
	for _, a := range ans.AVP {
		if a.Code != avp.SupportedFeatures {
			continue
		}
		n++
		if a.Flags&avp.Mbit != 0 {
			t.Fatal("Supported-Features has the M bit set in an answer")
		}
	}
	if n != 1 {
		t.Fatalf("%d Supported-Features AVPs, want 1", n)
	}
	if got := avputil.OfferedFeatureList(ans, 2); got != FeatureBitSMSInMME|FeatureBitPCSCFRestoration {
		t.Fatalf("Feature-List-ID 2 = %#x, want bits 0 and 16", got)
	}
	if got := avputil.OfferedFeatureList(ans, 1); got != 0 {
		t.Fatalf("Feature-List-ID 1 = %#x, want none", got)
	}
}

func experimentalResultCode(ans *diam.Message) uint32 {
	a, err := ans.FindAVP(avp.ExperimentalResultCode, 0)
	if err != nil || a == nil {
		return 0
	}
	return uint32(a.Data.(datatype.Unsigned32))
}

// TS 29.272 §7.1.9 NOTE 2: an M-bit ULR feature the HSS does not support
// rejects the ULR (TS 29.229 §7.2.1: DIAMETER_ERROR_FEATURE_UNSUPPORTED with
// the HSS's features). Nothing is stored.
func TestULRUnsupportedMandatoryFeature(t *testing.T) {
	for _, tc := range []struct {
		name     string
		id, bits uint32
	}{
		{"NR as Secondary RAT", 2, 1 << 27},
		{"ODB-all-APN", 1, 1 << 0},
		{"SMS in MME and Non-IP PDN", 2, FeatureBitSMSInMME | 1<<21},
	} {
		store := restorationULRStore()
		h := newS6aTestHandlers(store)
		ans, err := h.ULR(nil, ulrWithFeatures(t, avp.Mbit, tc.id, tc.bits))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		ans = decodeMessageForTest(t, ans)
		if got := experimentalResultCode(ans); got != avputil.DiameterErrorFeatureUnsupported {
			t.Fatalf("%s: Experimental-Result-Code %d, want 5011", tc.name, got)
		}
		requireS6aFeatures(t, ans)
		if store.lastMMEUpdate != nil {
			t.Fatalf("%s: serving MME stored", tc.name)
		}
	}
}

// Supported M-bit features, and any feature without the M bit (what
// vectorcore-mme sends: list 2 bit 0), are accepted; the ULA lists the HSS's
// features. A ULR without Supported-Features gets them too.
func TestULASupportedFeatures(t *testing.T) {
	for _, req := range []*diam.Message{
		ulrWithFeatures(t, avp.Mbit, 2, FeatureBitSMSInMME|FeatureBitPCSCFRestoration),
		ulrWithFeatures(t, 0, 2, FeatureBitSMSInMME),
		ulrWithFeatures(t, 0, 2, 1<<27),
		ulrWithFeatures(t, 0, 1, 0xff),
		decodeMessageForTest(t, buildSMSAwareULR(t, restorationIMSI, "", false)),
	} {
		h := newS6aTestHandlers(restorationULRStore())
		ans, err := h.ULR(nil, req)
		if err != nil {
			t.Fatal(err)
		}
		ans = decodeMessageForTest(t, ans)
		if got := experimentalResultCode(ans); got != 0 {
			t.Fatalf("Experimental-Result-Code %d, want success", got)
		}
		requireS6aFeatures(t, ans)
	}
}
