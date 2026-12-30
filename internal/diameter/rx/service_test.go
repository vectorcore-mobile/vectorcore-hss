package rx

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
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

// ruleRemoved returns the rule names of the Charging-Rule-Remove AVPs.
func ruleRemoved(m *diam.Message) []string {
	var out []string
	for _, a := range m.AVP {
		if a.Code == avpGxChargingRuleRemove {
			for _, n := range a.Data.(*diam.GroupedAVP).AVP {
				out = append(out, string(n.Data.(datatype.OctetString)))
			}
		}
	}
	return out
}

const (
	fdRTP1  = "permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000"
	fdRTCP1 = "permit out 17 from 192.0.2.10 4001 to 10.46.0.26 5001"
	fdRTP2  = "permit out 17 from 192.0.2.20 6000 to 10.46.0.26 5000"
	fdRTCP2 = "permit out 17 from 192.0.2.20 6001 to 10.46.0.26 5001"
)

// voice is an audio component as an IMS core sends it: RTP and RTCP.
func voice(status int32, rtp, rtcp string, avps ...*diam.AVP) *diam.AVP {
	return component(1, append([]*diam.AVP{enumAVP(avpMediaType, MediaTypeAudio), enumAVP(avpFlowStatus, status),
		flow(1, fdAVP(rtp)), flow(2, fdAVP(rtcp), enumAVP(512, FlowUsageRTCP))}, avps...)...)
}

// TS 29.214 §4.4.3, §5.3.11: the gate of the rule follows Flow-Status, RTCP
// stays enabled in both directions.
func TestFlowStatusSetsTheGate(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	bw := []*diam.AVP{u32AVP(avpMaxRequestedBWDL, 40000), u32AVP(avpMaxRequestedBWUL, 40000)}
	for _, status := range []int32{flowStatusDisabled, flowStatusEnabledUplink, flowStatusEnabledDownlink} {
		m := rt.lastRAR(t, voice(status, fdRTP1, fdRTCP1, bw...))
		rules := installed(m)
		if len(rules) != 2 || len(ruleRemoved(m)) != 0 ||
			rules[0].name != rule1 || rules[0].status != uint32(status) || rules[0].mbrDL != 40000 || !slices.Equal(rules[0].flows, []string{fdRTP1}) ||
			rules[1].name != rule1+"-2" || rules[1].status != flowStatusEnabled || rules[1].qci != 1 || rules[1].mbrDL != 2000 || !slices.Equal(rules[1].flows, []string{fdRTCP1}) {
			t.Fatalf("status %d: %+v, removed %v", status, rules, ruleRemoved(m))
		}
	}
	// The call is answered: one rule again, only the status was sent.
	m := rt.lastRAR(t, component(1, enumAVP(avpFlowStatus, flowStatusEnabled)))
	rules := installed(m)
	if len(rules) != 1 || rules[0].name != rule1 || rules[0].status != flowStatusEnabled || rules[0].mbrDL != 42000 ||
		!slices.Equal(rules[0].flows, []string{fdRTP1, fdRTCP1}) || !slices.Equal(ruleRemoved(m), []string{rule1 + "-2"}) {
		t.Fatalf("enabled: %+v, removed %v", rules, ruleRemoved(m))
	}
	if got := rt.h.sessions[resSID].components; len(got) != 1 {
		t.Errorf("session rules %v", got)
	}
}

// A sub-component's Flow-Status goes before the component's (§5.3.18).
func TestSubComponentFlowStatus(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	r := rt.oneRule(t, component(1, enumAVP(avpMediaType, MediaTypeAudio), enumAVP(avpFlowStatus, flowStatusEnabled),
		flow(1, fdAVP(fdRTP1), enumAVP(avpFlowStatus, flowStatusDisabled))))
	if r.status != flowStatusDisabled {
		t.Errorf("sub-component status: %+v", r)
	}
	r = rt.oneRule(t, component(1, enumAVP(avpFlowStatus, flowStatusEnabledUplink)))
	if r.status != flowStatusEnabledUplink {
		t.Errorf("new component status: %+v", r)
	}
}

// Flow-Status REMOVED (§5.3.11): the filters go, and with the last one the
// rule; the AF is not told about what it asked for.
func TestFlowStatusRemoved(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, append(subscribe(SpecificActionReleaseOfBearer), audio,
		component(2, enumAVP(avpMediaType, MediaTypeVideo), flow(1, fdAVP(fdRTP1)), flow(2, fdAVP(fdRTP2))))...)
	r := rt.oneRule(t, component(2, flow(1, enumAVP(avpFlowStatus, flowStatusRemoved))))
	if r.name != rule2 || !slices.Equal(r.flows, []string{fdRTP2}) {
		t.Fatalf("one flow removed: %+v", r)
	}
	// Without any flow, as an IMS core sends a rejected m= line.
	m := rt.lastRAR(t, component(2, enumAVP(avpMediaType, MediaTypeVideo), enumAVP(avpFlowStatus, flowStatusRemoved)))
	if len(installed(m)) != 0 || !slices.Equal(ruleRemoved(m), []string{rule2}) {
		t.Fatalf("component removed: %+v, removed %v", installed(m), ruleRemoved(m))
	}
	if rt.h.GxRuleReport(rt.h.sessions[resSID].gxSessionID, []gx.RuleReport{{Names: []string{rule2}, Status: gx.PCCRuleStatusInactive, FailureCode: -1}}); len(rt.toAF()) != 0 {
		t.Error("the AF was told about the rule it removed")
	}
	// Already gone, or never there: nothing to do on Gx.
	n := len(rt.pgw.sent)
	rt.aar(t, nil, component(2, enumAVP(avpFlowStatus, flowStatusRemoved)), component(7, enumAVP(avpFlowStatus, flowStatusRemoved)))
	if len(rt.pgw.sent) != n {
		t.Error("Gx RAR for a component without a rule")
	}
	// Offered again: a new start, nothing is left of the old filters.
	r = rt.oneRule(t, component(2, enumAVP(avpMediaType, MediaTypeVideo), flow(1, fdAVP(fdNew))))
	if r.name != rule2 || r.status != flowStatusEnabled || !slices.Equal(r.flows, []string{fdNew}) {
		t.Errorf("offered again: %+v", r)
	}
}

// TS 29.214 §A.3.1, §A.3.2: several dialogues of a forked call.
func TestForkedDialogues(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	several := enumAVP(523, sipForkingSeveralDialogues)
	rt.aar(t, nil, video, voice(flowStatusEnabled, fdRTP1, fdRTCP1, u32AVP(avpMaxRequestedBWDL, 60000), u32AVP(avpMaxRequestedBWUL, 20000)))

	// The second dialogue: other filters, closed, no video.
	m := rt.lastRAR(t, several, component(2, enumAVP(avpFlowStatus, flowStatusRemoved)),
		voice(flowStatusDisabled, fdRTP2, fdRTCP2, u32AVP(avpMaxRequestedBWDL, 30000), u32AVP(avpMaxRequestedBWUL, 30000)))
	var r gxRule
	for _, c := range installed(m) {
		if c.name == rule1 {
			r = c
		}
	}
	// The higher rate of the two, and 5% for RTCP.
	if len(ruleRemoved(m)) != 0 || r.status != flowStatusEnabled || r.mbrDL != 63000 || r.mbrUL != 31500 ||
		!slices.Equal(r.flows, []string{fdRTP1, fdRTP2, fdRTCP1, fdRTCP2}) {
		t.Fatalf("second dialogue: %+v, removed %v", r, ruleRemoved(m))
	}

	// The final answer is the second dialogue's: only what it says is left.
	m = rt.lastRAR(t, voice(flowStatusEnabled, fdRTP2, fdRTCP2, u32AVP(avpMaxRequestedBWDL, 30000), u32AVP(avpMaxRequestedBWUL, 30000)))
	rules := installed(m)
	if len(rules) != 1 || rules[0].mbrDL != 31500 || !slices.Equal(rules[0].flows, []string{fdRTP2, fdRTCP2}) ||
		!slices.Equal(ruleRemoved(m), []string{rule2}) {
		t.Fatalf("final answer: %+v, removed %v", rules, ruleRemoved(m))
	}
	// From here on what an AAR leaves out stays valid again.
	m = rt.lastRAR(t, component(2, enumAVP(avpMediaType, MediaTypeVideo), flow(1, fdAVP(fdNew))))
	if len(ruleRemoved(m)) != 0 || len(rt.h.sessions[resSID].components) != 2 {
		t.Errorf("after the forked phase: removed %v, rules %v", ruleRemoved(m), rt.h.sessions[resSID].components)
	}
}

func TestForkedGateAndRate(t *testing.T) {
	st := func(v datatype.Enumerated) MediaComponentDescription {
		return MediaComponentDescription{MediaComponentNumber: 1, FlowStatus: &v}
	}
	c := mergeComponent(nil, st(flowStatusEnabledUplink))
	low := datatype.Unsigned32(1000)
	next := st(flowStatusEnabledDownlink)
	next.MaxRequestedBWDL = &low
	c = mergeForked(c, next)
	if c.statusOf(serviceFlow{}) != flowStatusEnabled {
		t.Errorf("uplink and downlink: status %d", c.statusOf(serviceFlow{}))
	}
	// The first dialogue had the operator's rate.
	if dl, _ := c.bandwidth(nil, 128000); dl != 128000 {
		t.Errorf("rate %d, want 128000", dl)
	}
}

// TS 29.213 table 6.3.1, RTCP.
func TestRTCPRate(t *testing.T) {
	u := func(v uint32) *datatype.Unsigned32 { d := datatype.Unsigned32(v); return &d }
	for _, c := range []struct {
		rr, rs *datatype.Unsigned32
		want   uint64
	}{{nil, nil, 2000}, {u(2000), u(600), 2600}, {u(0), u(0), 0}, {u(3000), nil, 3000}, {nil, u(100), 2000}} {
		if got := (&serviceComponent{rr: c.rr, rs: c.rs}).rtcpRate(40000); got != c.want {
			t.Errorf("RR %v RS %v: %d, want %d", c.rr, c.rs, got, c.want)
		}
	}
}

// TS 29.214 §5.3.8.
func TestFilterRestriction(t *testing.T) {
	for _, fd := range []string{
		"permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000",
		"permit in 17 from 10.46.0.26 to 192.0.2.0/24 4000",
		"permit in 17 from any to 192.0.2.10 4000", "permit out ip from any to any",
		"permit out 17 from 2001:db8::1 4000 to 2001:db8:1::/64 5000", "",
	} {
		if r := filterRestriction(fd); r != "" {
			t.Errorf("%q refused: %s", fd, r)
		}
	}
	for _, fd := range []string{
		"deny out 17 from 192.0.2.10 4000 to 10.46.0.26 5000",
		"permit out 17 from 192.0.2.10 4000 to assigned 5000", "permit in 17 from assigned to any",
		"permit out 17 from !192.0.2.10 to 10.46.0.26",
		"permit out 17 from 192.0.2.10 4000-4001 to 10.46.0.26 5000", "permit out 17 from 192.0.2.10 to 10.46.0.26 5000,5001",
		"permit out 6 from 192.0.2.10 80 to 10.46.0.26 5000 established", "permit out 6 from 192.0.2.10 to 10.46.0.26 frag",
	} {
		if filterRestriction(fd) == "" {
			t.Errorf("%q accepted", fd)
		}
	}
}

func TestAARFilterRestrictions(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	bad := component(2, enumAVP(avpMediaType, MediaTypeVideo), flow(1, fdAVP("permit out 17 from any 4000-4002 to any")))
	refuse := func() {
		t.Helper()
		ans, err := rt.h.AAR(nil, buildAAR(t, resSID, audio, bad))
		if err != nil {
			t.Fatal(err)
		}
		if rc, exp := answerCodes(t, ans); rc != 0 || exp != DiameterFilterRestrictions {
			t.Fatalf("Result-Code %d Experimental-Result-Code %d, want 5062", rc, exp)
		}
	}
	refuse()
	if len(rt.h.sessions) != 0 || len(rt.pgw.sent) != 0 {
		t.Fatal("a refused AAR made an Rx session or a Gx RAR")
	}
	// A refused modification leaves the session as it is.
	rt.aar(t, nil, audio)
	refuse()
	if s := rt.h.sessions[resSID]; len(s.components) != 1 || len(s.service) != 1 || len(rt.pgw.sent) != 1 {
		t.Errorf("after the refusal: rules %v, %d Gx RARs", s.components, len(rt.pgw.sent))
	}
}
