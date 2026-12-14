package rx

import (
	"reflect"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// PCRF-7: Supported-Features on Rx answers, TS 29.214 §5.4.1.

// offer is a Supported-Features AVP of an AAR, 'M' bit set.
func offer(id, list uint32) *diam.AVP {
	return diam.NewAVP(avp.SupportedFeatures, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(id)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(list)),
	}})
}

// answerFeatures returns the Feature-List of each Supported-Features AVP in
// ans by Feature-List-ID, and fails if one has the 'M' bit set ("with the
// 'M' bit cleared").
func answerFeatures(t *testing.T, ans *diam.Message) map[uint32]uint32 {
	t.Helper()
	out := map[uint32]uint32{}
	for _, a := range ans.AVP {
		if a.Code != avp.SupportedFeatures {
			continue
		}
		if a.Flags&avp.Mbit != 0 {
			t.Fatal("Supported-Features with the 'M' bit set in an answer")
		}
		var id, list uint32
		for _, c := range a.Data.(*diam.GroupedAVP).AVP {
			switch c.Code {
			case avp.FeatureListID:
				id = uint32(c.Data.(datatype.Unsigned32))
			case avp.FeatureList:
				list = uint32(c.Data.(datatype.Unsigned32))
			}
		}
		if _, dup := out[id]; dup {
			t.Fatalf("two Supported-Features for Feature-List-ID %d", id)
		}
		out[id] = list
	}
	return out
}

func requireFeatures(t *testing.T, ans *diam.Message, want map[uint32]uint32) {
	t.Helper()
	if got := answerFeatures(t, ans); !reflect.DeepEqual(got, want) {
		t.Fatalf("answer Supported-Features %v, want %v", got, want)
	}
}

func TestAAAFeatureNegotiation(t *testing.T) {
	media := mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows})
	for _, tc := range []struct {
		name  string
		offer []*diam.AVP
		want  map[uint32]uint32
	}{
		// "If the AAR command does not contain any Supported-Features
		// AVP(s) ... the AAA command shall not include the
		// Supported-Features AVP."
		{"no offer", nil, map[uint32]uint32{}},
		// "indicating only the features that both the PCRF and AF support"
		{"Rel8 Rel9", []*diam.AVP{offer(1, 0x3)}, map[uint32]uint32{1: 0x1}},
		{"both lists", []*diam.AVP{offer(1, 0x1), offer(2, 0x1)}, map[uint32]uint32{1: 0x1, 2: 0x1}},
		// Nothing in common: the list is still answered, with no features.
		{"Rel10 only", []*diam.AVP{offer(1, 0x10)}, map[uint32]uint32{1: 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := newASRTest(t, diam.Success)
			ans, err := at.h.AAR(nil, buildAAR(t, "pcscf;1;feat", append([]*diam.AVP{media}, tc.offer...)...))
			if err != nil {
				t.Fatalf("AAR: %v", err)
			}
			if rc, _ := answerCodes(t, ans); rc != diam.Success {
				t.Fatalf("AAA Result-Code %d; the features must not refuse the AAR", rc)
			}
			requireFeatures(t, ans, tc.want)
		})
	}
}

// Only "the first answer within the Diameter session" indicates the
// features: not a modification AAA, nor the STA (TS 29.214 §5.6.6).
func TestLaterRxAnswersCarryNoFeatures(t *testing.T) {
	at := newASRTest(t, diam.Success)
	media := mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows})
	first, err := at.h.AAR(nil, buildAAR(t, "pcscf;1;call", media, offer(1, 0x1)))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	requireFeatures(t, first, map[uint32]uint32{1: 0x1})

	mod, err := at.h.AAR(nil, buildAAR(t, "pcscf;1;call", media, offer(1, 0x1)))
	if err != nil {
		t.Fatalf("modification AAR: %v", err)
	}
	requireFeatures(t, mod, map[uint32]uint32{})

	sta := at.strMessage(t, "pcscf;1;call")
	requireFeatures(t, sta, map[uint32]uint32{})
}

// A failed initial AAR is still the first answer: features negotiated.
func TestAAABindingFailureNegotiatesFeatures(t *testing.T) {
	h := aarHandlers(storeWithoutIMSSession())
	ans, err := h.AAR(nil, buildAAR(t, "pcscf;1;bindfail", mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows}), offer(1, 0x1)))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	if _, erc := answerCodes(t, ans); erc != DiameterIPCANSessionNotAvailable {
		t.Fatalf("Experimental-Result-Code %d", erc)
	}
	requireFeatures(t, ans, map[uint32]uint32{1: 0x1})
}
