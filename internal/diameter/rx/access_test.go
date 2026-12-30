package rx

import (
	"slices"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const imsGxSession = "smf;1790704676;51;app_gx"

func intPtr(v int) *int { return &v }

// setAccess stores info for the IMS Gx session of the test UE.
func (rt *resTest) setAccess(info models.AccessInfo) {
	b := rt.h.store.(aarStore).b
	for i := range b.serving {
		if *b.serving[i].PCRFSessionID == imsGxSession {
			b.serving[i].AccessInfo = info
		}
	}
}

func (rt *resTest) aaa(t *testing.T, avps ...*diam.AVP) *diam.Message {
	t.Helper()
	ans, err := rt.h.AAR(nil, buildAAR(t, resSID, avps...))
	if err != nil {
		t.Fatal(err)
	}
	if rc, _ := answerCodes(t, ans); rc != diam.Success {
		t.Fatalf("AAA Result-Code %d", rc)
	}
	return ans
}

func enums(m *diam.Message, code uint32) []int {
	var out []int
	for _, a := range m.AVP {
		if v, ok := a.Data.(datatype.Enumerated); ok && a.Code == code {
			out = append(out, int(v))
		}
	}
	return out
}

// chargingID is an Access-Network-Charging-Identifier with the components of
// its Flows.
type chargingID struct {
	value      string
	components []uint32
}

func chargingIDsOf(t *testing.T, m *diam.Message) []chargingID {
	t.Helper()
	var out []chargingID
	for _, a := range m.AVP {
		if a.Code != avpAccessNetworkChargingIdentifier {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			t.Fatalf("Access-Network-Charging-Identifier is a %T", a.Data)
		}
		var c chargingID
		for _, x := range g.AVP {
			switch x.Code {
			case gx.AVPAccessNetworkChargingIDValue:
				c.value = string(x.Data.Serialize())
			case avpFlows:
				c.components = append(c.components, uint32(x.Data.(*diam.GroupedAVP).AVP[0].Data.(datatype.Unsigned32)))
			}
		}
		out = append(out, c)
	}
	return out
}

// TS 29.214 §4.4.1, §4.4.2: the AAA has the IP-CAN and RAT type, and once
// the charging identifier of the IP-CAN session.
func TestAAAAccessInformation(t *testing.T) {
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.setAccess(models.AccessInfo{IPCANType: intPtr(5), RATType: intPtr(1004), ChargingID: strPtr("0a0b"), ChargingAddress: strPtr("192.0.2.1")})
	ans := rt.aaa(t, audio)
	if got := enums(ans, gx.AVPIPCANType); !slices.Equal(got, []int{5}) {
		t.Errorf("IP-CAN-Type %v", got)
	}
	if got := enums(ans, gx.AVPRATType); !slices.Equal(got, []int{1004}) {
		t.Errorf("RAT-Type %v", got)
	}
	if got := chargingIDsOf(t, ans); len(got) != 1 || got[0].value != "\x0a\x0b" || len(got[0].components) != 0 {
		t.Errorf("charging identifiers %+v", got)
	}
	if a, _ := ans.FindAVP(gx.AVPAccessNetworkChargingAddress, Vendor3GPP); a == nil {
		t.Error("no Access-Network-Charging-Address")
	}
	ans = rt.aaa(t, video)
	if len(chargingIDsOf(t, ans)) != 0 || len(enums(ans, gx.AVPIPCANType)) != 1 {
		t.Errorf("modification: %v", ans)
	}

	rt = newResTest(t, true, raaWith(diam.Success))
	ans = rt.aaa(t, audio)
	if len(enums(ans, gx.AVPIPCANType)) != 0 || len(enums(ans, gx.AVPRATType)) != 0 || len(chargingIDsOf(t, ans)) != 0 {
		t.Errorf("nothing known: %v", ans)
	}
}

// §4.4.6.4.
func TestIPCANChangeNotification(t *testing.T) {
	change := gx.AccessReport{Info: models.AccessInfo{IPCANType: intPtr(6), RATType: intPtr(0)}, AccessChanged: true,
		ANGWAddresses: []datatype.Address{datatype.Address([]byte{192, 0, 2, 7})}}
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, append(subscribe(specificActionIPCANChange), audio)...)
	rt.h.GxAccessReport("other", change)
	if len(rt.toAF()) != 0 {
		t.Fatal("informed about another Gx session")
	}
	rt.h.GxAccessReport(imsGxSession, change)
	sent := rt.toAF()
	if len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	requireRAR(t, sent[0], specificActionIPCANChange)
	if c, r := enums(sent[0], gx.AVPIPCANType), enums(sent[0], gx.AVPRATType); !slices.Equal(c, []int{6}) || !slices.Equal(r, []int{0}) {
		t.Errorf("IP-CAN-Type %v RAT-Type %v", c, r)
	}
	if a, _ := sent[0].FindAVP(gx.AVPANGWAddress, Vendor3GPP); a == nil {
		t.Error("no AN-GW-Address")
	}

	rt = newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, audio)
	rt.h.GxAccessReport(imsGxSession, change)
	if len(rt.toAF()) != 0 {
		t.Error("informed an AF that did not subscribe")
	}
}

// §4.4.6.5, TS 29.212 §4.5.4.4.
func TestChargingIdentifierNotification(t *testing.T) {
	asks := func(m *diam.Message) bool {
		for _, a := range m.AVP {
			if a.Code == avpGxChargingRuleInstall {
				for _, c := range a.Data.(*diam.GroupedAVP).AVP {
					if c.Code == gx.AVPChargingCorrelationIndicator {
						return true
					}
				}
			}
		}
		return false
	}
	base := []int{2, 7, 22}

	// Without a subscription the PCEF is not asked.
	rt := newResTest(t, true, raaWith(diam.Success))
	m := rt.lastRAR(t, audio)
	if got := enums(m, gx.AVPEventTrigger); !slices.Equal(got, base) || asks(m) {
		t.Errorf("no subscription: triggers %v, asks %v", got, asks(m))
	}

	rt = newResTest(t, true, raaWith(diam.Success))
	m = rt.lastRAR(t, append(subscribe(specificActionChargingCorrelationExchange), audio, video)...)
	if got := enums(m, gx.AVPEventTrigger); !slices.Equal(got, append(base, 28)) || !asks(m) {
		t.Errorf("subscription: triggers %v, asks %v", got, asks(m))
	}
	ids := gx.AccessReport{ChargingIDs: []gx.ChargingID{{Value: "id1", Rules: []string{rule1, "other"}}, {Value: "id2", Rules: []string{rule2}}}}
	rt.h.GxAccessReport(imsGxSession, ids)
	rt.h.GxAccessReport(imsGxSession, ids) // reported again: no news
	sent := rt.toAF()
	if len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	requireRAR(t, sent[0], specificActionChargingCorrelationExchange, 1, 2) // the Flows in the identifiers
	got := chargingIDsOf(t, sent[0])
	if len(got) != 2 || got[0].value != "id1" || !slices.Equal(got[0].components, []uint32{1}) || got[1].value != "id2" || !slices.Equal(got[1].components, []uint32{2}) {
		t.Errorf("charging identifiers %+v", got)
	}

	// The IP-CAN session has one identifier and it is known: no need to ask.
	rt = newResTest(t, true, raaWith(diam.Success))
	rt.setAccess(models.AccessInfo{ChargingID: strPtr("0a0b")})
	if m = rt.lastRAR(t, append(subscribe(specificActionChargingCorrelationExchange), audio)...); asks(m) {
		t.Error("asked for a known identifier")
	}
	// A new one for the whole session.
	rt.h.GxAccessReport(imsGxSession, gx.AccessReport{Info: models.AccessInfo{ChargingID: strPtr("0c")}, ChargingIDChanged: true})
	if sent = rt.toAF(); len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	if got = chargingIDsOf(t, sent[0]); len(got) != 1 || got[0].value != "\x0c" || len(got[0].components) != 0 {
		t.Errorf("session identifier %+v", got)
	}
}

// §5.3.13, INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION.
func TestSuccessfulAllocationNotification(t *testing.T) {
	active := []gx.RuleReport{{Names: []string{rule1}, Status: gx.PCCRuleStatusActive, FailureCode: -1}}
	rt := newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, append(subscribe(specificActionSuccessfulAllocation), audio, video)...)
	rt.h.GxRuleReport(imsGxSession, active)
	sent := rt.toAF()
	if len(sent) != 1 {
		t.Fatalf("%d requests to the AF, want 1", len(sent))
	}
	requireRAR(t, sent[0], specificActionSuccessfulAllocation, 1)

	rt = newResTest(t, true, raaWith(diam.Success))
	rt.aar(t, nil, append(subscribe(SpecificActionReleaseOfBearer), audio)...)
	rt.h.GxRuleReport(imsGxSession, active)
	if len(rt.toAF()) != 0 {
		t.Error("informed an AF that did not subscribe")
	}
}
