package cx

import (
	"reflect"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func newPoolHandlers(store repository.Repository, pool ...string) *Handlers {
	return NewHandlers(&config.Config{
		HSS: config.HSSConfig{OriginHost: "hss.example.net", OriginRealm: "example.net", SCSCFPool: pool},
	}, store, zap.NewNop(), nil)
}

// capabilityNames returns the Server-Name entries inside Server-Capabilities;
// it fails if Server-Capabilities is absent.
func capabilityNames(t *testing.T, ans *diam.Message) []string {
	t.Helper()
	sc := findCxAVP(ans, avpServerCapabilities, Vendor3GPP)
	if sc == nil {
		t.Fatal("missing Server-Capabilities")
	}
	var names []string
	for _, c := range sc.Data.(*diam.GroupedAVP).AVP {
		if c.Code == avpServerName && c.VendorID == Vendor3GPP {
			names = append(names, string(c.Data.(datatype.UTF8String)))
		}
	}
	return names
}

// TS 29.228 §6.1.1.1 step 6: first registration, "The HSS shall not return
// any S-CSCF name"; §6.7: steering by Server-Name inside Server-Capabilities.
func TestUARFirstRegistrationSteersInsideServerCapabilities(t *testing.T) {
	loadCxTestDict(t)
	h := newPoolHandlers(twoSubscribers(), scscfA, scscfB)
	req := func() *diam.Message {
		return newUARRequest("311435000070570"+imsDomain, "sip:+16752012832"+imsDomain)
	}

	ans, err := h.UAR(nil, req())
	if err != nil {
		t.Fatalf("UAR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterFirstRegistration)
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("top-level Server-Name %v on a first registration", a.Data)
	}
	if got := capabilityNames(t, ans); !reflect.DeepEqual(got, []string{scscfA, scscfB}) {
		t.Fatalf("Server-Capabilities names = %v, want [%s %s]", got, scscfA, scscfB)
	}

	// Rotated on the next answer.
	ans, _ = h.UAR(nil, req())
	if got := capabilityNames(t, ans); !reflect.DeepEqual(got, []string{scscfB, scscfA}) {
		t.Fatalf("second Server-Capabilities names = %v, want [%s %s]", got, scscfB, scscfA)
	}
}

func TestUARFirstRegistrationWithoutPoolSendsEmptyServerCapabilities(t *testing.T) {
	loadCxTestDict(t)
	ans, _ := newPoolHandlers(twoSubscribers()).UAR(nil, newUARRequest("311435000070570"+imsDomain, "sip:+16752012832"+imsDomain))
	requireExperimentalResult(t, ans, DiameterFirstRegistration)
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("top-level Server-Name %v on a first registration", a.Data)
	}
	if got := capabilityNames(t, ans); len(got) != 0 {
		t.Fatalf("Server-Capabilities names = %v, want none", got)
	}
}

// TS 29.228 §6.1.4.1 step 3: DIAMETER_UNREGISTERED_SERVICE carries "the same
// server capability set that is sent in the user registration status
// response during the registration".
func TestLIRUnregisteredServiceSendsSameServerCapabilities(t *testing.T) {
	loadCxTestDict(t)
	h := newPoolHandlers(noSCSCFStore(ifcXML("", cnf(spt(0, 1, scTermUnreg)))), scscfA, scscfB)
	ans, err := h.LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterUnregisteredService)
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("top-level Server-Name %v with DIAMETER_UNREGISTERED_SERVICE", a.Data)
	}
	if got := capabilityNames(t, ans); !reflect.DeepEqual(got, []string{scscfA, scscfB}) {
		t.Fatalf("Server-Capabilities names = %v, want [%s %s]", got, scscfA, scscfB)
	}
}

// TS 29.228 §6.1.1.1 step 5: REGISTRATION_AND_CAPABILITIES returns
// Server-Capabilities, Result-Code DIAMETER_SUCCESS and no S-CSCF name, also
// when an S-CSCF is assigned.
func TestUARRegistrationAndCapabilitiesReturnsNoName(t *testing.T) {
	loadCxTestDict(t)
	store := twoSubscribers()
	store.subs[0].SCSCF = strp(scscfA)
	store.subs[0].SCSCFRegState = intp(1) // registered
	h := newPoolHandlers(store, scscfA, scscfB)

	req := newUARRequest("311435000070570"+imsDomain, "sip:+16752012832"+imsDomain)
	req.NewAVP(avpUserAuthorizationType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(UATRegistrationAndCapabilities))
	ans, err := h.UAR(nil, req)
	if err != nil {
		t.Fatalf("UAR failed: %v", err)
	}
	requireResultCodeSuccess(t, ans)
	if er := findCxAVP(ans, avp.ExperimentalResult, 0); er != nil {
		t.Fatalf("Experimental-Result present: %v", er.Data)
	}
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("top-level Server-Name %v with REGISTRATION_AND_CAPABILITIES", a.Data)
	}
	if got := capabilityNames(t, ans); !reflect.DeepEqual(got, []string{scscfA, scscfB}) {
		t.Fatalf("Server-Capabilities names = %v, want [%s %s]", got, scscfA, scscfB)
	}
}
