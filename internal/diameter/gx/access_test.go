package gx

import (
	"bytes"
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func accessEnum(code uint32, v int32) *diam.AVP {
	return diam.NewAVP(code, avp.Vbit, Vendor3GPP, datatype.Enumerated(v))
}

func chargingIDGx(value string, session bool, rules ...string) *diam.AVP {
	avps := []*diam.AVP{diam.NewAVP(AVPAccessNetworkChargingIDValue, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(value))}
	for _, r := range rules {
		avps = append(avps, diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(r)))
	}
	if session {
		avps = append(avps, accessEnum(avpIPCANSessionChargingScope, 0))
	}
	return diam.NewAVP(avpAccessNetworkChargingIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: avps})
}

// accessStore keeps the row between CCRs.
type accessStore struct{ ccriStore }

func (s *accessStore) GetServingAPNBySession(ctx context.Context, sid string) (*models.ServingAPN, error) {
	if len(s.upserts) == 0 {
		return s.ccriStore.GetServingAPNBySession(ctx, sid)
	}
	return &s.upserts[len(s.upserts)-1], nil
}

// wireMessage returns m as it is read from the wire.
func wireMessage(t *testing.T, m *diam.Message) *diam.Message {
	t.Helper()
	b, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	out, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAccessInformationOfCCRs(t *testing.T) {
	loadGxTestDicts(t)
	store, pub := &accessStore{}, &gxAddPublisher{}
	var reports []AccessReport
	h := (&Handlers{store: store, log: zap.NewNop(), pub: pub, timeout: time.Second}).
		OnAccessReport(func(_ string, r AccessReport) { reports = append(reports, r) })
	ccr := func(reqType int, avps ...*diam.AVP) *diam.Message {
		t.Helper()
		m := diam.NewRequest(diam.CreditControl, AppIDGx, nil)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("smf;1;51;app_gx"))
		m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("smf"))
		m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
		m.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(reqType))
		m.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
		m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(1)),
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String("001010000000001")),
		}})
		for _, a := range avps {
			m.AddAVP(a)
		}
		ans, err := h.CCR(addrConn{}, wireMessage(t, m))
		if err != nil {
			t.Fatal(err)
		}
		return ans
	}
	triggers := func(m *diam.Message) (out []int) {
		for _, a := range m.AVP {
			if a.Code == avpEventTrigger {
				out = append(out, int(a.Data.(datatype.Enumerated)))
			}
		}
		return out
	}
	last := func() models.AccessInfo { return store.upserts[len(store.upserts)-1].AccessInfo }

	// The CCR-I of an EPC: its charging identifier is the default bearer's.
	ans := ccr(CCRequestTypeInitial, accessEnum(AVPIPCANType, 5), accessEnum(AVPRATType, 1004), chargingIDGx("\x00\x00\x00\x01", false),
		diam.NewAVP(AVPAccessNetworkChargingAddress, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Address([]byte{192, 0, 2, 1})))
	if got := triggers(ans); !reflect.DeepEqual(got, []int{2, 7}) {
		t.Errorf("CCA-I event triggers %v, want RAT_CHANGE and IP-CAN_CHANGE", got)
	}
	five, eutran, addr := 5, 1004, "192.0.2.1"
	want := models.AccessInfo{IPCANType: &five, RATType: &eutran, ChargingAddress: &addr}
	if !reflect.DeepEqual(last(), want) || len(reports) != 0 {
		t.Fatalf("CCR-I: stored %+v, %d reports", last(), len(reports))
	}

	// A CCR-U without access AVPs changes nothing.
	ans = ccr(CCRequestTypeUpdate)
	if !reflect.DeepEqual(last(), want) || len(reports) != 0 || len(triggers(ans)) != 0 || len(pub.added) != 1 {
		t.Fatalf("CCR-U: stored %+v, %d reports, %d events", last(), len(reports), len(pub.added))
	}
	// The same values again are no change.
	ccr(CCRequestTypeUpdate, accessEnum(AVPIPCANType, 5), accessEnum(AVPRATType, 1004))
	if len(reports) != 0 {
		t.Fatalf("no change, reported %+v", reports)
	}

	// Handover to a WLAN (RAT-Type 0).
	ccr(CCRequestTypeUpdate, accessEnum(AVPIPCANType, 6), accessEnum(AVPRATType, 0),
		diam.NewAVP(AVPANGWAddress, avp.Vbit, Vendor3GPP, datatype.Address([]byte{192, 0, 2, 7})))
	if len(reports) != 1 || !reports[0].AccessChanged || *reports[0].Info.IPCANType != 6 || *reports[0].Info.RATType != 0 || len(reports[0].ANGWAddresses) != 1 ||
		*last().RATType != 0 || len(pub.added) != 2 || *pub.added[1].RATType != 0 {
		t.Fatalf("handover: %+v, stored %+v", reports, last())
	}

	// Charging identifiers: of two rules, then of the session.
	ccr(CCRequestTypeUpdate, chargingIDGx("id", false, "r1", "r2"))
	if len(reports) != 2 || reports[1].AccessChanged || !reflect.DeepEqual(reports[1].ChargingIDs, []ChargingID{{"id", []string{"r1", "r2"}}}) || last().ChargingID != nil {
		t.Fatalf("rule identifier: %+v", reports)
	}
	ccr(CCRequestTypeUpdate, chargingIDGx("\x0a\x0b", true))
	if len(reports) != 3 || !reports[2].ChargingIDChanged || last().ChargingID == nil || *last().ChargingID != "0a0b" {
		t.Fatalf("session identifier: %+v", reports)
	}

	// A new session of the APN starts without the old information.
	ccr(CCRequestTypeInitial)
	if !reflect.DeepEqual(last(), models.AccessInfo{}) {
		t.Errorf("new session: %+v", last())
	}
}

// TS 29.212 §4.5.1: a resource request of the UE is refused with 5144; there
// is no rule for its filters.
func TestUEInitiatedResourceRequestRejected(t *testing.T) {
	ans, store := runCCR(t, CCRequestTypeUpdate, accessEnum(avpEventTrigger, eventTriggerResourceModificationRequest))
	if a, _ := ans.FindAVP(avp.ResultCode, 0); a != nil {
		t.Errorf("Result-Code %v next to the Experimental-Result", a)
	}
	a, err := ans.FindAVP(avp.ExperimentalResultCode, 0)
	if err != nil || a.Data.(datatype.Unsigned32) != 5144 {
		t.Fatalf("Experimental-Result-Code %v, %v, want 5144", a, err)
	}
	for _, code := range []uint32{avpCCRequestType, avpCCRequestNumber} {
		if a, _ := ans.FindAVP(code, 0); a == nil {
			t.Errorf("CCA without AVP %d", code)
		}
	}
	if len(store.upserts) != 0 {
		t.Error("the refused CCR-U changed the session")
	}
	// Any other event is answered as before.
	ans, _ = runCCR(t, CCRequestTypeUpdate, accessEnum(avpEventTrigger, eventTriggerRATChange))
	if a, _ := ans.FindAVP(avp.ResultCode, 0); a == nil || a.Data.(datatype.Unsigned32) != diam.Success {
		t.Errorf("RAT_CHANGE: Result-Code %v", a)
	}
}
