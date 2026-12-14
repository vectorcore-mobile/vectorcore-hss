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

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// reportStore knows no APN: the rest of the CCR-U is not under test.
type reportStore struct{ ccrtStore }

func (s *reportStore) GetAPNByName(context.Context, string) (*models.APN, error) {
	return nil, repository.ErrNotFound
}

// TS 29.212 §4.5.6, §4.5.12: the Charging-Rule-Reports of a CCR-U reach Rx;
// those of other request types do not.
func TestCCRUpdateReportsRules(t *testing.T) {
	loadGxTestDicts(t)
	for _, tc := range []struct {
		name    string
		reqType int
		want    []RuleReport
	}{
		{"CCR-U", CCRequestTypeUpdate, []RuleReport{
			{Names: []string{"rx-a", "rx-b"}, Status: PCCRuleStatusInactive, FailureCode: 10},
			{Names: []string{"rx-c"}, Status: PCCRuleStatusActive, FailureCode: -1},
		}},
		{"CCR-T", CCRequestTypeTermination, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handlers{store: &reportStore{}, log: zap.NewNop(), pub: geored.NoopTypedPublisher{}, timeout: time.Second}
			var got []RuleReport
			var gotSession string
			h.OnRuleReport(func(sid string, r []RuleReport) { gotSession, got = sid, r })

			m := diam.NewRequest(diam.CreditControl, AppIDGx, nil)
			m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("smf;1;51;app_gx"))
			m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("smf"))
			m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
			m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
			m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDGx))
			m.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(tc.reqType))
			m.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(1))
			m.NewAVP(AVPChargingRuleReport, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("rx-a")),
				diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("rx-b")),
				diam.NewAVP(AVPPCCRuleStatus, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(PCCRuleStatusInactive)),
				diam.NewAVP(AVPRuleFailureCode, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(10)),
			}})
			m.NewAVP(AVPChargingRuleReport, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("rx-c")),
				diam.NewAVP(AVPPCCRuleStatus, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(PCCRuleStatusActive)),
			}})
			// Through the wire, as the PCEF sends it.
			b, err := m.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if m, err = diam.ReadMessage(bytes.NewReader(b), dict.Default); err != nil {
				t.Fatal(err)
			}
			if _, err := h.CCR(nil, m); err != nil {
				t.Fatalf("CCR: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("reports %+v, want %+v", got, tc.want)
			}
			if tc.want != nil && gotSession != "smf;1;51;app_gx" {
				t.Fatalf("session %q", gotSession)
			}
		})
	}
}
