package rx

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

func u32AVP(code, v uint32) *diam.AVP {
	return diam.NewAVP(code, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(v))
}

func enumAVP(code uint32, v int32) *diam.AVP {
	return diam.NewAVP(code, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(v))
}

func fdAVP(s string) *diam.AVP {
	return diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.IPFilterRule(s))
}

func groupAVP(code uint32, avps ...*diam.AVP) *diam.AVP {
	return diam.NewAVP(code, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: avps})
}

// component is a Media-Component-Description, flow a Media-Sub-Component.
func component(number uint32, avps ...*diam.AVP) *diam.AVP {
	return groupAVP(avpMediaComponentDescription, append([]*diam.AVP{u32AVP(avpMediaComponentNumber, number)}, avps...)...)
}

func flow(number uint32, avps ...*diam.AVP) *diam.AVP {
	return groupAVP(avpMediaSubComponent, append([]*diam.AVP{u32AVP(avpFlowNumber, number)}, avps...)...)
}

// gxRule is what a Gx RAR says about one rule.
type gxRule struct {
	name                string
	qci, status         uint32
	mbrDL, mbrUL, gbrDL uint32
	flows               []string
}

// installed returns the Charging-Rule-Definitions of a Gx RAR.
func installed(m *diam.Message) []gxRule {
	var out []gxRule
	for _, a := range m.AVP {
		if a.Code != avpGxChargingRuleInstall {
			continue
		}
		for _, d := range a.Data.(*diam.GroupedAVP).AVP {
			if d.Code != avpGxChargingRuleDefinition {
				continue
			}
			var r gxRule
			for _, c := range d.Data.(*diam.GroupedAVP).AVP {
				switch c.Code {
				case avpGxChargingRuleName:
					r.name = string(c.Data.(datatype.OctetString))
				case avpGxFlowStatus:
					r.status = binary.BigEndian.Uint32(c.Data.Serialize())
				case avpGxFlowInformation:
					// The PCRF only sends these; the Gx dictionary lacks them.
					g, err := diam.DecodeGrouped(datatype.Grouped(c.Data.Serialize()), AppIDRx, dict.Default)
					if err != nil {
						panic(err)
					}
					for _, f := range g.AVP {
						if f.Code == avpFlowDescription {
							r.flows = append(r.flows, string(f.Data.Serialize()))
						}
					}
				case avpGxQoSInformation:
					for _, q := range c.Data.(*diam.GroupedAVP).AVP {
						switch q.Code {
						case avpGxQoSClassIdentifier:
							r.qci = uint32(q.Data.(datatype.Enumerated))
						case avpMaxRequestedBWDL:
							r.mbrDL = uint32(q.Data.(datatype.Unsigned32))
						case avpMaxRequestedBWUL:
							r.mbrUL = uint32(q.Data.(datatype.Unsigned32))
						case avpGxGuaranteedBitrateDL:
							r.gbrDL = uint32(q.Data.(datatype.Unsigned32))
						}
					}
				}
			}
			out = append(out, r)
		}
	}
	return out
}

// lastRAR sends an AAR and returns the one Gx RAR it caused.
func (rt *resTest) lastRAR(t *testing.T, avps ...*diam.AVP) *diam.Message {
	t.Helper()
	before := len(rt.pgw.sent)
	rt.aar(t, nil, avps...)
	if len(rt.pgw.sent) != before+1 {
		t.Fatalf("%d Gx RARs for one AAR, want 1", len(rt.pgw.sent)-before)
	}
	return rt.pgw.sent[before]
}

func (rt *resTest) oneRule(t *testing.T, avps ...*diam.AVP) gxRule {
	t.Helper()
	rules := installed(rt.lastRAR(t, avps...))
	if len(rules) != 1 {
		t.Fatalf("rules %+v, want 1", rules)
	}
	return rules[0]
}

const (
	fdDown = "permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000"
	fdNew  = "permit out 17 from 192.0.2.10 4002 to 10.46.0.26 5000"
)

// TS 29.214 §5.3.16, §5.3.18: what a modification leaves out stays valid.
func TestModificationKeepsOmittedInformation(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	first := rt.oneRule(t, component(2, enumAVP(avpMediaType, MediaTypeVideo),
		u32AVP(avpMaxRequestedBWDL, 300000), u32AVP(avpMaxRequestedBWUL, 200000), flow(1, fdAVP(fdDown))))
	if first.qci != 2 || first.mbrDL != 300000 || first.mbrUL != 200000 || first.gbrDL != 300000 || !slices.Equal(first.flows, []string{fdDown}) {
		t.Fatalf("initial: %+v", first)
	}
	// Only new filters: still video, still its bandwidth.
	r := rt.oneRule(t, component(2, flow(1, fdAVP(fdNew))))
	if r.name != first.name || r.qci != 2 || r.mbrDL != 300000 || r.mbrUL != 200000 || !slices.Equal(r.flows, []string{fdNew}) {
		t.Errorf("new filters: %+v", r)
	}
	// Only a new downlink bandwidth.
	r = rt.oneRule(t, component(2, u32AVP(avpMaxRequestedBWDL, 250000)))
	if r.qci != 2 || r.mbrDL != 250000 || r.mbrUL != 200000 || !slices.Equal(r.flows, []string{fdNew}) {
		t.Errorf("new bandwidth: %+v", r)
	}
	// Another Rx session starts from nothing.
	delete(rt.h.sessions, resSID)
	r = rt.oneRule(t, component(2, enumAVP(avpMediaType, MediaTypeVideo)))
	if r.mbrDL != 512000 || len(r.flows) != 0 {
		t.Errorf("new session: %+v", r)
	}
}

// The value of a sub-component goes before that of the component, until the
// component gives a new one (§5.3.18).
func TestSubComponentBandwidth(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	r := rt.oneRule(t, component(1, enumAVP(avpMediaType, MediaTypeAudio), u32AVP(avpMaxRequestedBWDL, 60000), u32AVP(avpMaxRequestedBWUL, 60000),
		flow(1, fdAVP(fdDown), u32AVP(avpMaxRequestedBWDL, 40000))))
	if r.mbrDL != 40000 || r.mbrUL != 60000 {
		t.Errorf("sub-component value: %+v", r)
	}
	// Two media flows: the sum (TS 29.213 table 6.3.2).
	r = rt.oneRule(t, component(1, flow(2, fdAVP(fdNew), u32AVP(avpMaxRequestedBWDL, 30000), u32AVP(avpMaxRequestedBWUL, 10000))))
	if r.mbrDL != 70000 || r.mbrUL != 70000 || !slices.Equal(r.flows, []string{fdDown, fdNew}) {
		t.Errorf("two flows: %+v", r)
	}
	r = rt.oneRule(t, component(1, u32AVP(avpMaxRequestedBWDL, 20000)))
	if r.mbrDL != 40000 || r.mbrUL != 70000 {
		t.Errorf("new component value: %+v", r)
	}
}

// TS 29.213 table 6.3.1: RR- and RS-Bandwidth are the rate of RTCP; media
// without Max-Requested-Bandwidth gets the operator's value.
func TestRTCPBandwidthIsNotTheMediaRate(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	r := rt.oneRule(t, component(1, enumAVP(avpMediaType, MediaTypeAudio), u32AVP(avpRRBandwidth, 2000), u32AVP(avpRSBandwidth, 600),
		flow(1, fdAVP(fdDown))))
	if r.mbrDL != 128000 || r.mbrUL != 128000 || r.gbrDL != 128000 {
		t.Errorf("got %+v, want 128000", r)
	}
	// Above the operator's value: limited to it.
	r = rt.oneRule(t, component(1, u32AVP(avpMaxRequestedBWDL, 4294967295), flow(2, fdAVP(fdNew))))
	if r.mbrDL != 128000 {
		t.Errorf("limit: %+v", r)
	}
}
