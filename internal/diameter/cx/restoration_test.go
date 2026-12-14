package cx

import (
	"bytes"
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

type fakeRestorer struct {
	supported bool
	asked     []string // IMSIs checked
	requested []string // IMSIs an IDR was requested for
}

func (f *fakeRestorer) PCSCFRestorationSupported(_ context.Context, imsi string) (bool, error) {
	f.asked = append(f.asked, imsi)
	return f.supported, nil
}

func (f *fakeRestorer) RequestPCSCFRestoration(imsi string) { f.requested = append(f.requested, imsi) }

// newRestorationSAR adds what our S-CSCF sends: Supported-Features list 1
// bit 3 with M set (TS 29.229 §7.2.1) and SAR-Flags bit 0 (§6.3.63).
func newRestorationSAR(serverName string, sat int) *diam.Message {
	req := newSARRequest(serverName, sat)
	req.NewAVP(avp.SupportedFeatures, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avpFeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avpFeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1<<3)),
	}})
	req.NewAVP(avpSARFlags, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	return req
}

// requireSupportedFeatures: TS 29.229 §7.2.1, Supported-Features list 1 with
// P-CSCF-Restoration-mechanism (bit 3), 'M' bit not set in an answer.
func requireSupportedFeatures(t *testing.T, ans *diam.Message) {
	t.Helper()
	a := findCxAVP(ans, avp.SupportedFeatures, Vendor3GPP)
	if a == nil {
		t.Fatal("answer has no Supported-Features")
	}
	if a.Flags&avp.Mbit != 0 {
		t.Fatal("Supported-Features has the M bit set in an answer")
	}
	var id, list uint32
	for _, c := range a.Data.(*diam.GroupedAVP).AVP {
		switch c.Code {
		case avpFeatureListID:
			id = uint32(c.Data.(datatype.Unsigned32))
		case avpFeatureList:
			list = uint32(c.Data.(datatype.Unsigned32))
		}
	}
	if id != 1 || list != 1<<2|1<<3 {
		t.Fatalf("Supported-Features = list %d bits %#x, want list 1 bits 2 and 3", id, list)
	}
}

// TS 29.228 §6.1.2.1: no serving node supports the feature → stop
// processing, DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED; nothing stored,
// no IDR.
func TestSARRestorationNoServingNodeSupport(t *testing.T) {
	for _, sat := range []int{SATUnregisteredUser, SATAdministrativeDeregistration} {
		h, store, pub := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
		r := &fakeRestorer{}
		h.WithPCSCFRestorer(r)
		ans, err := h.SAR(nil, newRestorationSAR(scscfA, sat))
		if err != nil {
			t.Fatalf("SAR failed: %v", err)
		}
		requireExperimentalResult(t, ans, DiameterErrorServingNodeFeatureUnsupported)
		requireSupportedFeatures(t, ans)
		if store.updates != 0 || len(pub.got) != 0 {
			t.Fatalf("sat %d: state changed (%d updates)", sat, store.updates)
		}
		requireState(t, store, scscfA, models.IMSRegStateRegistered)
		if len(r.asked) != 1 || r.asked[0] != sarIMSI || len(r.requested) != 0 {
			t.Fatalf("sat %d: asked %v requested %v", sat, r.asked, r.requested)
		}
	}
}

// Without the S6a side wired in, no serving node supports it.
func TestSARRestorationWithoutRestorer(t *testing.T) {
	h, _, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	ans, _ := h.SAR(nil, newRestorationSAR(scscfA, SATUnregisteredUser))
	requireExperimentalResult(t, ans, DiameterErrorServingNodeFeatureUnsupported)
}

// UNREGISTERED_USER with support: Unregistered, DIAMETER_SUCCESS, IDR to the
// serving node (TS 29.228 §6.1.2.1; TS 23.380 §5.4.2.1 step 5).
func TestSARRestorationUnregisteredUser(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	r := &fakeRestorer{supported: true}
	h.WithPCSCFRestorer(r)
	ans, err := h.SAR(nil, newRestorationSAR(scscfA, SATUnregisteredUser))
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	requireResultCodeSuccess(t, ans)
	requireSupportedFeatures(t, ans)
	requireState(t, store, scscfA, models.IMSRegStateUnregistered)
	if len(r.requested) != 1 || r.requested[0] != sarIMSI {
		t.Fatalf("IDR requested for %v, want [%s]", r.requested, sarIMSI)
	}
}

// The IDENTITY_ALREADY_REGISTERED check applies only "If the
// P-CSCF-Restoration-Indication is not included in SAR-Flags AVP": a
// restoration SAR from another S-CSCF stores the requesting S-CSCF's name.
func TestSARRestorationFromOtherSCSCF(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	r := &fakeRestorer{supported: true}
	h.WithPCSCFRestorer(r)
	ans, _ := h.SAR(nil, newRestorationSAR(scscfB, SATUnregisteredUser))
	requireResultCodeSuccess(t, ans)
	requireState(t, store, scscfB, models.IMSRegStateUnregistered)
	if len(r.requested) != 1 {
		t.Fatalf("IDR requested %v, want one", r.requested)
	}
}

// ADMINISTRATIVE_DEREGISTRATION with support: Not Registered, S-CSCF name
// cleared, IDR sent.
func TestSARRestorationAdministrativeDeregistration(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	r := &fakeRestorer{supported: true}
	h.WithPCSCFRestorer(r)
	ans, _ := h.SAR(nil, newRestorationSAR(scscfA, SATAdministrativeDeregistration))
	requireResultCodeSuccess(t, ans)
	requireState(t, store, "", models.IMSRegStateNotRegistered)
	if len(r.requested) != 1 {
		t.Fatalf("IDR requested %v, want one", r.requested)
	}
}

// The indication is defined only for UNREGISTERED_USER and
// ADMINISTRATIVE_DEREGISTRATION; with another type it has no effect.
func TestSARRestorationFlagIgnoredForOtherTypes(t *testing.T) {
	h, store, _ := newSARTest(t, nil, nil)
	r := &fakeRestorer{}
	h.WithPCSCFRestorer(r)
	ans, _ := h.SAR(nil, newRestorationSAR(scscfA, SATRegistration))
	requireResultCodeSuccess(t, ans)
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
	if len(r.asked) != 0 || len(r.requested) != 0 {
		t.Fatalf("asked %v requested %v", r.asked, r.requested)
	}
}

// A SAR without the indication keeps the 5005 rule and never asks S6a.
func TestSARNoRestorationFlagKeepsAlreadyRegistered(t *testing.T) {
	h, _, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	r := &fakeRestorer{supported: true}
	h.WithPCSCFRestorer(r)
	ans, _ := h.SAR(nil, newSARRequest(scscfB, SATUnregisteredUser))
	requireExperimentalResult(t, ans, DiameterErrorIdentityAlreadyRegistered)
	requireSupportedFeatures(t, ans)
	if len(r.asked) != 0 || len(r.requested) != 0 {
		t.Fatalf("asked %v requested %v", r.asked, r.requested)
	}
}

// On the wire: SAR-Flags and Supported-Features decode with the Cx
// dictionary, and the SAA encodes.
func TestSARRestorationWire(t *testing.T) {
	h, _, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	h.WithPCSCFRestorer(&fakeRestorer{supported: true})
	b, err := newRestorationSAR(scscfA, SATUnregisteredUser).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	req, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	if !sarRestoration(req) {
		t.Fatal("SAR-Flags bit 0 not decoded")
	}
	ans, err := h.SAR(nil, req)
	if err != nil {
		t.Fatal(err)
	}
	ab, err := ans.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	back, err := diam.ReadMessage(bytes.NewReader(ab), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	requireResultCodeSuccess(t, back)
	requireSupportedFeatures(t, back)
}
