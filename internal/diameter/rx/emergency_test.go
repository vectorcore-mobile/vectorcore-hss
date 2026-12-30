package rx

import (
	"encoding/binary"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
)

func serviceURN(v string) *diam.AVP {
	return diam.NewAVP(525, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(v))
}

// newEmergencyTest: the test UE's IMS session is one of the APN apn; "sos" is
// the emergency APN.
func newEmergencyTest(t *testing.T, apn string) *resTest {
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.h.pcrf = config.PCRFConfig{EmergencyAPNs: []string{"SOS"}}
	b := rt.h.store.(aarStore).b
	for i := range b.serving {
		if *b.serving[i].PCRFSessionID == imsGxSession {
			b.serving[i].APNName = apn
		}
	}
	return rt
}

// ruleARPs returns the ARP of each rule installed by a Gx RAR.
func ruleARPs(m *diam.Message) []gx.ARP {
	var out []gx.ARP
	var walk func([]*diam.AVP)
	walk = func(avps []*diam.AVP) {
		for _, a := range avps {
			g, ok := a.Data.(*diam.GroupedAVP)
			if !ok {
				continue
			}
			if a.Code != avpGxAllocationRetentionPri {
				walk(g.AVP)
				continue
			}
			var arp gx.ARP
			for _, x := range g.AVP {
				v := binary.BigEndian.Uint32(x.Data.Serialize())
				switch x.Code {
				case avpGxPriorityLevel:
					arp.Priority = v
				case avpGxPreemptionCapability:
					arp.Capability = v
				case avpGxPreemptionVulnerability:
					arp.Vulnerability = v
				}
			}
			out = append(out, arp)
		}
	}
	walk(m.AVP)
	return out
}

// TS 29.214 §4.4.1.
func TestNonEmergencySessionOnEmergencyAPN(t *testing.T) {
	signalling := mediaComponent(0, nil, mediaSub{flowUsage: uptr(FlowUsageAFSignalling)})
	for _, tt := range []struct {
		name string
		apn  string
		avps []*diam.AVP
		want uint32 // Experimental-Result-Code, 0: success
	}{
		{"no Service-URN", "sos", []*diam.AVP{audio}, 5066},
		{"another service", "sos", []*diam.AVP{serviceURN("counseling"), audio}, 5066},
		{"looks like sos", "sos", []*diam.AVP{serviceURN("sosx"), audio}, 5066},
		{"no media", "sos", nil, 5066},
		{"sos", "sos", []*diam.AVP{serviceURN("sos"), audio}, 0},
		{"sos.police", "sos", []*diam.AVP{serviceURN("sos.police"), audio}, 0},
		{"signalling path", "sos", []*diam.AVP{signalling}, 0},
		{"normal APN", "ims", []*diam.AVP{audio}, 0},
		{"emergency call on a normal APN", "ims", []*diam.AVP{serviceURN("sos"), audio}, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := newEmergencyTest(t, tt.apn)
			ans, err := rt.h.AAR(nil, buildAAR(t, resSID, tt.avps...))
			if err != nil {
				t.Fatal(err)
			}
			rc, exp := answerCodes(t, ans)
			if tt.want == 0 {
				if rc != diam.Success {
					t.Fatalf("Result-Code %d, Experimental-Result-Code %d", rc, exp)
				}
				return
			}
			if rc != 0 || exp != tt.want {
				t.Fatalf("Result-Code %d, Experimental-Result-Code %d, want %d", rc, exp, tt.want)
			}
			if len(rt.pgw.sent) != 0 || len(rt.h.sessions) != 0 {
				t.Fatal("the refused AAR had an effect")
			}
		})
	}

	// Without the list no APN is an emergency APN.
	rt := newEmergencyTest(t, "sos")
	rt.h.pcrf = config.PCRFConfig{}
	rt.aar(t, nil, audio)
}

// TS 29.212 §4.5.15.2.2.2: the operator's ARP, here the emergency APN's, also
// when the call is modified.
func TestEmergencyCallARP(t *testing.T) {
	emergency := gx.ARP{Priority: 1, Capability: 0, Vulnerability: 1}
	requireARP := func(m *diam.Message, want gx.ARP) {
		t.Helper()
		got := ruleARPs(m)
		if len(got) == 0 {
			t.Fatal("no rule")
		}
		for _, a := range got {
			if a != want {
				t.Fatalf("ARP %+v, want %+v", a, want)
			}
		}
	}
	rt := newEmergencyTest(t, "sos")
	requireARP(rt.lastRAR(t, serviceURN("sos"), audio), emergency)
	requireARP(rt.lastRAR(t, video), emergency) // §4.4.2: no Service-URN needed

	rt = newEmergencyTest(t, "ims")
	if got := ruleARPs(rt.lastRAR(t, audio)); len(got) == 0 || got[0] == emergency || got[0].Capability != 1 || got[0].Vulnerability != 0 {
		t.Fatalf("normal call: ARP %+v", got)
	}

	// The emergency APN has no record: the call goes on with the normal ARP.
	rt = newEmergencyTest(t, "e911")
	rt.h.pcrf.EmergencyAPNs = []string{"e911"}
	if got := ruleARPs(rt.lastRAR(t, serviceURN("sos"), audio)); len(got) == 0 || got[0].Capability != 1 {
		t.Fatalf("no APN record: ARP %+v", got)
	}
}

// TS 29.212 §4.5.15.1: the call of a UE that is not a subscriber is bound by
// its address, whatever identity the AF gives.
func TestEmergencyCallWithoutSubscriber(t *testing.T) {
	rt := newEmergencyTest(t, "sos")
	b := rt.h.store.(aarStore).b
	for i := range b.serving {
		if *b.serving[i].PCRFSessionID == imsGxSession {
			b.serving[i].SubscriberID = 0
		}
	}
	if len(ruleARPs(rt.lastRAR(t, serviceURN("sos"), audio))) == 0 {
		t.Fatal("no rule for the call")
	}
}
