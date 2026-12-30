package rx

import (
	"bytes"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
)

// PCRF-4: the AF is told when the rules of its session fail or lose their
// bearer (TS 29.214 §4.4.1, §4.4.2, §4.4.6.2; TS 29.212 §4.5.2, §4.5.6,
// §4.5.12).

const resSID = "pcscf;1;call"

// gxPGW records the Gx RARs and answers each with raa (nil: no answer).
type gxPGW struct {
	diam.Conn
	mu   sync.Mutex
	sent []*diam.Message
	raa  func(req *diam.Message) *diam.Message
	h    *Handlers
}

func (c *gxPGW) Write(b []byte) (int, error) {
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent = append(c.sent, m)
	c.mu.Unlock()
	if c.raa != nil {
		if ans := c.raa(m); ans != nil {
			go c.h.HandleAnswer(nil, ans)
		}
	}
	return len(b), nil
}

type resPeers struct {
	af  *afConn
	pgw *gxPGW // nil: the PGW is not connected
}

func (p resPeers) GetConn(host string) (diam.Conn, bool) {
	switch {
	case host == afHost:
		return p.af, true
	case host == pgwHost && p.pgw != nil:
		return p.pgw, true
	}
	return nil, false
}

type resTest struct {
	h   *Handlers
	af  *afConn
	pgw *gxPGW
}

// newResTest: the AF answers every request with success; the PGW answers
// each Gx RAR with raa, or is not connected when connected is false.
func newResTest(t *testing.T, connected bool, raa func(*diam.Message) *diam.Message) *resTest {
	t.Helper()
	buildAAR(t, "dict-load")
	rt := &resTest{af: &afConn{asa: diam.Success}}
	peers := resPeers{af: rt.af}
	if connected {
		rt.pgw = &gxPGW{raa: raa}
		peers.pgw = rt.pgw
	}
	rt.h = &Handlers{
		store: aarStore{b: newCaptureBindingStore()}, log: zap.NewNop(), peers: peers,
		originHost: "pcrf.epc.mnc099.mcc246.3gppnetwork.org", originRealm: "epc.mnc099.mcc246.3gppnetwork.org",
		sessions: map[string]*rxSession{}, pending: map[txKey]chan *diam.Message{},
		async:      func(f func()) { f() },
		afterFunc:  func(time.Duration, func()) {},
		asaTimeout: time.Second, abortGrace: time.Minute,
	}
	rt.af.h = rt.h
	if rt.pgw != nil {
		rt.pgw.h = rt.h
	}
	return rt
}

// raaWith answers a Gx RAR with Result-Code code and the reports.
func raaWith(code uint32, reports ...*diam.AVP) func(*diam.Message) *diam.Message {
	return func(req *diam.Message) *diam.Message {
		ans := diam.NewMessage(req.Header.CommandCode, req.Header.CommandFlags&^diam.RequestFlag, gx.AppIDGx,
			req.Header.HopByHopID, req.Header.EndToEndID, dict.Default)
		sid, _ := req.FindAVP(avp.SessionID, 0)
		ans.AddAVP(sid)
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(code))
		for _, r := range reports {
			ans.AddAVP(r)
		}
		return ans
	}
}

// report is a Charging-Rule-Report (TS 29.212 §5.3.18); status or failure
// -1 leaves the AVP out.
func report(status, failure int, rules ...string) *diam.AVP {
	var avps []*diam.AVP
	for _, r := range rules {
		avps = append(avps, diam.NewAVP(avpGxChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(r)))
	}
	if status >= 0 {
		avps = append(avps, diam.NewAVP(gx.AVPPCCRuleStatus, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(status)))
	}
	if failure >= 0 {
		avps = append(avps, diam.NewAVP(gx.AVPRuleFailureCode, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(failure)))
	}
	return diam.NewAVP(gx.AVPChargingRuleReport, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: avps})
}

func subscribe(actions ...uint32) []*diam.AVP {
	var out []*diam.AVP
	for _, a := range actions {
		out = append(out, diam.NewAVP(avpSpecificAction, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(a)))
	}
	return out
}

var (
	audio = mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows})
	video = mediaComponent(2, uptr(MediaTypeVideo), mediaSub{fds: sipFlows})
	rule1 = rxChargingRuleName(resSID, 1)
	rule2 = rxChargingRuleName(resSID, 2)
)

// aar sends an AAR for resSID with the given AVPs; the AAA must succeed
// (TS 29.214 §4.4.1: before or in parallel with the rule provisioning).
func (rt *resTest) aar(t *testing.T, conn diam.Conn, avps ...*diam.AVP) {
	t.Helper()
	ans, err := rt.h.AAR(conn, buildAAR(t, resSID, avps...))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	if ans == nil {
		return // written to conn
	}
	if rc, _ := answerCodes(t, ans); rc != diam.Success {
		t.Fatalf("AAA Result-Code %d", rc)
	}
}

// toAF returns the requests the PCRF sent to the AF.
func (rt *resTest) toAF() []*diam.Message {
	rt.af.mu.Lock()
	defer rt.af.mu.Unlock()
	var out []*diam.Message
	for _, m := range rt.af.sent {
		if m.Header.CommandFlags&diam.RequestFlag != 0 {
			out = append(out, m)
		}
	}
	return out
}

// requireRAR checks one Rx RAR with the Specific-Action and the
// Media-Component-Numbers in its Flows (TS 29.214 §5.6.3, §5.3.10).
func requireRAR(t *testing.T, m *diam.Message, action uint32, components ...uint32) {
	t.Helper()
	if m.Header.CommandCode != cmdRAR || m.Header.ApplicationID != AppIDRx {
		t.Fatalf("command %d app %d, want an Rx RAR", m.Header.CommandCode, m.Header.ApplicationID)
	}
	sa, _ := m.FindAVPs(avpSpecificAction, Vendor3GPP)
	if len(sa) != 1 || uint32(sa[0].Data.(datatype.Enumerated)) != action {
		t.Fatalf("Specific-Action %v, want [%d]", sa, action)
	}
	flows, _ := m.FindAVPs(avpFlows, Vendor3GPP)
	var got []uint32
	for _, f := range flows {
		for _, c := range f.Data.(*diam.GroupedAVP).AVP {
			if c.Code == avpMediaComponentNumber {
				got = append(got, uint32(c.Data.(datatype.Unsigned32)))
			}
		}
	}
	if len(got) != len(components) {
		t.Fatalf("Flows media components %v, want %v", got, components)
	}
	for i := range got {
		if got[i] != components[i] {
			t.Fatalf("Flows media components %v, want %v", got, components)
		}
	}
	for _, code := range []uint32{avp.DestinationHost, avp.DestinationRealm, avp.AuthApplicationID} {
		if a, _ := m.FindAVP(code, 0); a == nil {
			t.Fatalf("RAR without AVP %d", code)
		}
	}
}

func requireASR(t *testing.T, m *diam.Message) {
	t.Helper()
	if m.Header.CommandCode != cmdASR {
		t.Fatalf("command %d, want an ASR", m.Header.CommandCode)
	}
	a, _ := m.FindAVP(avpAbortCause, Vendor3GPP)
	if a == nil || a.Data.(datatype.Enumerated) != AbortCauseBearerReleased {
		t.Fatalf("Abort-Cause %v, want BEARER_RELEASED (TS 29.214 §5.3.1)", a)
	}
}

// TS 29.212 §4.5.2: the RAR installing the rules asks for the resource
// allocation confirmation.
func TestGxRARAsksForAllocationConfirmation(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, audio)
	if len(rt.pgw.sent) != 1 {
		t.Fatalf("%d Gx RARs", len(rt.pgw.sent))
	}
	rar := rt.pgw.sent[0]
	// The complete list (§4.5.3): RAT_CHANGE, IP-CAN_CHANGE,
	// SUCCESSFUL_RESOURCE_ALLOCATION.
	if et := enums(rar, gx.AVPEventTrigger); !slices.Equal(et, []int{2, 7, 22}) {
		t.Fatalf("Event-Trigger %v, want [2 7 22]", et)
	}
	install, _ := rar.FindAVP(avpGxChargingRuleInstall, Vendor3GPP)
	found := false
	for _, c := range install.Data.(*diam.GroupedAVP).AVP {
		if c.Code == gx.AVPResourceAllocationNotification {
			found = c.Data.(datatype.Enumerated) == gx.ResourceAllocationNotificationEnable && c.Flags&avp.Mbit == 0
		}
	}
	if !found {
		t.Fatal("Charging-Rule-Install without Resource-Allocation-Notification ENABLE_NOTIFICATION, 'M' bit clear")
	}
	if len(rt.toAF()) != 0 {
		t.Fatal("AF informed of a success")
	}
}

// TS 29.212 §4.5.12: a validation failure comes in the RAA. One of two
// rules failed: RAR INDICATION_OF_FAILED_RESOURCES_ALLOCATION with its
// media component (§4.4.1, §4.4.6.2). Both failed: ASR.
func TestRAAReportedFailure(t *testing.T) {
	t.Run("some flows", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success, report(gx.PCCRuleStatusInactive, 12, rule2)))
		rt.aar(t, nil, append([]*diam.AVP{audio, video}, subscribe(SpecificActionFailedResourcesAllocation)...)...)
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		requireRAR(t, sent[0], SpecificActionFailedResourcesAllocation, 2)
		if names := rt.h.sessions[resSID].ruleNames(); len(names) != 1 || names[0] != rule1 {
			t.Fatalf("rules kept %v, want [%s]", names, rule1)
		}
	})
	t.Run("all flows", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success, report(gx.PCCRuleStatusInactive, 12, rule1)))
		rt.aar(t, nil, append([]*diam.AVP{audio}, subscribe(SpecificActionFailedResourcesAllocation)...)...)
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		requireASR(t, sent[0])
		if !rt.h.sessions[resSID].aborted {
			t.Fatal("session not marked aborted")
		}
	})
}

// "if the AF has previously subscribed using the Specific-Action AVP in the
// AAR command" (§4.4.6.2): no subscription, no RAR and no ASR (operator
// decision 2026-12-14, answer 4). Kamailio ims_qos and vectorcore-IMS ask
// for release and loss of bearer only.
func TestNoNotificationWithoutSubscription(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success, report(gx.PCCRuleStatusInactive, 12, rule1)))
	rt.aar(t, nil, append([]*diam.AVP{audio}, subscribe(2, SpecificActionReleaseOfBearer)...)...)
	if n := len(rt.toAF()); n != 0 {
		t.Fatalf("%d requests to the AF, want none", n)
	}
}

// An RAA with an error and no report: the RAR was not carried out, so every
// new rule failed.
func TestRAAErrorFailsEveryRule(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.UnableToComply))
	rt.aar(t, nil, append([]*diam.AVP{audio}, subscribe(SpecificActionFailedResourcesAllocation)...)...)
	sent := rt.toAF()
	if len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	requireASR(t, sent[0])
}

// No PGW connection when the AAR arrives: every flow failed; the AAA goes
// first, then the ASR (§4.4.1: "the PCRF shall send the AA Answer
// immediately and before the AS Request"). Operator answers 4 (2026-12-14).
func TestNoPGWConnection(t *testing.T) {
	rt := newResTest(t, false, nil)
	rt.aar(t, rt.af, append([]*diam.AVP{audio}, subscribe(SpecificActionFailedResourcesAllocation)...)...)
	rt.af.mu.Lock()
	sent := append([]*diam.Message(nil), rt.af.sent...)
	rt.af.mu.Unlock()
	var cmds []uint32
	for _, m := range sent {
		if m.Header.CommandCode == diam.AA || m.Header.CommandFlags&diam.RequestFlag != 0 {
			cmds = append(cmds, m.Header.CommandCode)
		}
	}
	if len(cmds) != 2 || cmds[0] != diam.AA || cmds[1] != cmdASR {
		t.Fatalf("written to the AF %v, want [AAA ASR]", cmds)
	}
}

// A rule reported INACTIVE after the PCEF confirmed its allocation lost its
// bearer: INDICATION_OF_RELEASE_OF_BEARER. Before the confirmation:
// INDICATION_OF_FAILED_RESOURCES_ALLOCATION (operator decision 2026-12-14).
func TestCCRReportReleaseOrFailure(t *testing.T) {
	both := subscribe(SpecificActionReleaseOfBearer, SpecificActionFailedResourcesAllocation)
	t.Run("release after confirmation", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio, video}, both...)...)
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusActive, -1, rule1, rule2))))
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusInactive, 10, rule2))))
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		requireRAR(t, sent[0], SpecificActionReleaseOfBearer, 2)
	})
	t.Run("failure without confirmation", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio, video}, both...)...)
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusInactive, 10, rule2))))
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		requireRAR(t, sent[0], SpecificActionFailedResourcesAllocation, 2)
	})
	t.Run("last flow released", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio}, both...)...)
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusActive, -1, rule1))))
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusInactive, 10, rule1))))
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		requireASR(t, sent[0])
	})
	t.Run("temporarily inactive is not reported", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio}, subscribe(2, SpecificActionReleaseOfBearer)...)...)
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusTemporarilyInactive, -1, rule1))))
		if n := len(rt.toAF()); n != 0 {
			t.Fatalf("%d requests to the AF, want none", n)
		}
	})
}

// A failed modification of an installed rule: the PCEF keeps it (TS 29.212
// §4.5.12); the AF gets INDICATION_OF_FAILED_RESOURCES_ALLOCATION (§4.4.2).
func TestModificationFailureKeepsRule(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	sub := subscribe(SpecificActionFailedResourcesAllocation)
	rt.aar(t, nil, append([]*diam.AVP{audio}, sub...)...)
	rt.pgw.raa = raaWith(diam.Success, report(gx.PCCRuleStatusActive, 5, rule1))
	rt.aar(t, nil, audio) // modification; the subscription stays from the initial AAR
	sent := rt.toAF()
	if len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	requireRAR(t, sent[0], SpecificActionFailedResourcesAllocation, 1)
	if names := rt.h.sessions[resSID].ruleNames(); len(names) != 1 {
		t.Fatalf("rules %v, want the rule kept", names)
	}
}

// Reports for rules of no Rx session, or of another Gx session, change
// nothing.
func TestUnrelatedReportIgnored(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, append([]*diam.AVP{audio}, subscribe(SpecificActionFailedResourcesAllocation)...)...)
	rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(gx.PCCRuleStatusInactive, 10, "other-rule"))))
	rt.h.applyRuleReports("smf;other;gx", gx.RuleReports(ccrU(report(gx.PCCRuleStatusInactive, 10, rule1))))
	if n := len(rt.toAF()); n != 0 {
		t.Fatalf("%d requests to the AF, want none", n)
	}
}

// ccrU is a message carrying the reports, as a CCR-U would.
func ccrU(reports ...*diam.AVP) *diam.Message {
	m := diam.NewRequest(diam.CreditControl, gx.AppIDGx, dict.Default)
	for _, r := range reports {
		m.AddAVP(r)
	}
	return m
}

// SRVCC (TS 29.212 §A.3.6, §B.3.11): the rules end with PS_TO_CS_HANDOVER,
// and so does the AF session (Abort-Cause, TS 29.214 §5.3.1).
func TestPSToCSHandoverAbortCause(t *testing.T) {
	for _, c := range []struct {
		name    string
		reports [][]gx.RuleReport // one CCR-U each
		want    int
	}{
		{"handover", [][]gx.RuleReport{{{Names: []string{rule1, rule2}, Status: gx.PCCRuleStatusInactive, FailureCode: 13}}}, AbortCausePSToCSHandover},
		{"voice handed over, video released", [][]gx.RuleReport{{
			{Names: []string{rule1}, Status: gx.PCCRuleStatusInactive, FailureCode: 13},
			{Names: []string{rule2}, Status: gx.PCCRuleStatusInactive, FailureCode: -1}}}, AbortCausePSToCSHandover},
		{"video lost later", [][]gx.RuleReport{
			{{Names: []string{rule1}, Status: gx.PCCRuleStatusInactive, FailureCode: 13}},
			{{Names: []string{rule2}, Status: gx.PCCRuleStatusInactive, FailureCode: -1}}}, AbortCauseBearerReleased},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt := newResTest(t, true, raaWith(diam.Success))
			rt.aar(t, nil, append(subscribe(SpecificActionReleaseOfBearer, SpecificActionFailedResourcesAllocation), audio, video)...)
			gxSID := rt.h.sessions[resSID].gxSessionID
			rt.h.GxRuleReport(gxSID, []gx.RuleReport{{Names: []string{rule1, rule2}, Status: gx.PCCRuleStatusActive, FailureCode: -1}})
			for _, r := range c.reports {
				rt.h.GxRuleReport(gxSID, r)
			}
			sent := rt.toAF()
			if len(sent) != len(c.reports) {
				t.Fatalf("%d requests to the AF, want %d", len(sent), len(c.reports))
			}
			asr := sent[len(sent)-1]
			if a, _ := asr.FindAVP(avpAbortCause, Vendor3GPP); asr.Header.CommandCode != cmdASR || a == nil || int(a.Data.(datatype.Enumerated)) != c.want {
				t.Fatalf("command %d Abort-Cause %v, want an ASR with %d", asr.Header.CommandCode, a, c.want)
			}
		})
	}
}

// mediaStatuses reads a RAR from the wire: Media-Component-Number to
// Media-Component-Status, -1 without one (TS 29.214 §5.3.10, §5.3.48).
func mediaStatuses(t *testing.T, m *diam.Message) map[uint32]int {
	t.Helper()
	raw, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if m, err = diam.ReadMessage(bytes.NewReader(raw), dict.Default); err != nil {
		t.Fatal(err)
	}
	out := map[uint32]int{}
	flows, _ := m.FindAVPs(avpFlows, Vendor3GPP)
	for _, f := range flows {
		mc, status := uint32(0), -1
		for _, c := range f.Data.(*diam.GroupedAVP).AVP {
			switch c.Code {
			case 518:
				mc = uint32(c.Data.(datatype.Unsigned32))
			case 549:
				status = int(c.Data.(datatype.Unsigned32))
				// Table 5.3.0.1: V must be set, M must not.
				if c.Flags&avp.Vbit == 0 || c.Flags&avp.Mbit != 0 || c.VendorID != Vendor3GPP {
					t.Fatalf("Media-Component-Status flags %#x vendor %d", c.Flags, c.VendorID)
				}
			}
		}
		out[mc] = status
	}
	return out
}

// TS 29.214 §4.4.2 NOTE 6, §5.3.48: 0 is ACTIVE, 1 is INACTIVE, and none
// counts as inactive.
func TestFailedAllocationMediaStatus(t *testing.T) {
	const active, inactive, none = 0, 1, -1
	sub := subscribe(SpecificActionReleaseOfBearer, SpecificActionFailedResourcesAllocation)
	for _, tc := range []struct {
		name    string
		reports []*diam.AVP
		want    map[uint32]int
	}{
		{"failed change, rule kept", []*diam.AVP{report(0, 10, rule2)}, map[uint32]int{2: active}},
		{"rule gone", []*diam.AVP{report(1, 10, rule2)}, map[uint32]int{2: inactive}},
		{"one kept, one gone", []*diam.AVP{report(0, 10, rule1), report(1, 10, rule2)}, map[uint32]int{1: active, 2: inactive}},
		{"no status from the PCEF", []*diam.AVP{report(-1, 10, rule2)}, map[uint32]int{2: none}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newResTest(t, true, raaWith(diam.Success))
			rt.aar(t, nil, append([]*diam.AVP{audio, video}, sub...)...)
			rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(tc.reports...)))
			sent := rt.toAF()
			if len(sent) != 1 {
				t.Fatalf("%d requests to the AF, want 1", len(sent))
			}
			if got := mediaStatuses(t, sent[0]); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("status %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("the Gx RAR of a change is refused", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio}, sub...)...)
		rt.pgw.raa = raaWith(diam.UnableToComply)
		rt.aar(t, nil, audio, video) // audio stays as it was, video is new
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		if got, want := mediaStatuses(t, sent[0]), map[uint32]int{1: active, 2: inactive}; !reflect.DeepEqual(got, want) {
			t.Fatalf("status %v, want %v", got, want)
		}
	})
	t.Run("a released bearer has no status", func(t *testing.T) {
		rt := newResTest(t, true, raaWith(diam.Success))
		rt.aar(t, nil, append([]*diam.AVP{audio, video}, sub...)...)
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(0, -1, rule1, rule2))))
		rt.h.applyRuleReports(imsGx, gx.RuleReports(ccrU(report(1, 10, rule2))))
		sent := rt.toAF()
		if len(sent) != 1 {
			t.Fatalf("%d requests to the AF, want 1", len(sent))
		}
		if got, want := mediaStatuses(t, sent[0]), map[uint32]int{2: none}; !reflect.DeepEqual(got, want) {
			t.Fatalf("status %v, want %v", got, want)
		}
	})
}

// A media component can have more than one rule.
func TestAddMedia(t *testing.T) {
	for _, tc := range []struct{ a, b, want int }{{0, 0, 0}, {0, 1, 1}, {1, 0, 1}, {1, 1, 1}, {0, -1, -1}, {-1, 1, 1}} {
		media := addMedia(addMedia(nil, ruleEvent{9, 1, tc.a}), ruleEvent{9, 1, tc.b})
		if len(media) != 1 || media[0].status != tc.want {
			t.Errorf("status %d and %d: %v, want one component with %d", tc.a, tc.b, media, tc.want)
		}
	}
}
