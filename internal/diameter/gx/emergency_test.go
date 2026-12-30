package gx

import (
	"context"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// noSubStore knows no subscriber.
type noSubStore struct {
	accessStore
	err error
}

func (s *noSubStore) GetSubscriberByIMSI(context.Context, string) (*models.Subscriber, error) {
	return nil, s.err
}
func (s *noSubStore) UpsertEmergencySubscriber(context.Context, *models.EmergencySubscriber) error {
	return nil
}

// TS 29.212 §4.5.15.1: the session of an emergency APN is stored without an
// IMSI, or with one of no subscriber, so that Rx can bind the call.
func TestEmergencySessionWithoutSubscriber(t *testing.T) {
	loadGxTestDicts(t)
	for _, tt := range []struct {
		name, imsi, apn string
		err             error
		stored          bool
	}{
		{"no IMSI", "", "sos", repository.ErrNotFound, true},
		{"unknown IMSI", "001010000000009", "sos.mnc001.mcc001.gprs", repository.ErrNotFound, true},
		{"another APN", "001010000000009", "ims", repository.ErrNotFound, false},
		{"lookup failed", "001010000000009", "sos", context.DeadlineExceeded, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store, pub := &noSubStore{err: tt.err}, &gxAddPublisher{}
			h := &Handlers{store: store, log: zap.NewNop(), pub: pub, timeout: time.Second, pcrf: config.PCRFConfig{EmergencyAPNs: []string{"sos"}}}
			ccr := func(reqType int, apn string, avps ...*diam.AVP) {
				t.Helper()
				m := diam.NewRequest(diam.CreditControl, AppIDGx, nil)
				m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("smf;1;51;app_gx"))
				m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("smf"))
				m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
				m.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(reqType))
				m.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
				if tt.imsi != "" {
					m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
						diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(1)),
						diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String(tt.imsi)),
					}})
				}
				if apn != "" {
					m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(apn))
				}
				for _, a := range avps {
					m.AddAVP(a)
				}
				ans, err := h.CCR(addrConn{}, wireMessage(t, m))
				if err != nil {
					t.Fatal(err)
				}
				if a, _ := ans.FindAVP(avp.ResultCode, 0); a == nil || a.Data.(datatype.Unsigned32) != diam.Success {
					t.Fatalf("Result-Code %v", a)
				}
			}
			ccr(CCRequestTypeInitial, tt.apn, diam.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.OctetString([]byte{10, 47, 0, 1})))
			if !tt.stored {
				if len(store.upserts) != 0 || len(pub.added) != 0 {
					t.Fatalf("stored %+v", store.upserts)
				}
				return
			}
			// A CCR-U without Called-Station-Id keeps the APN and the address.
			ccr(CCRequestTypeUpdate, "", accessEnum(AVPRATType, 1004))
			if len(store.upserts) != 2 || len(pub.added) != 2 {
				t.Fatalf("%d rows, %d events", len(store.upserts), len(pub.added))
			}
			for i, r := range store.upserts {
				if r.SubscriberID != 0 || r.APNName != "sos" || r.UEIP == nil || *r.UEIP != "10.47.0.1" || *r.ServingPGWPeer != "smf" || !pub.added[i].NoSubscriber {
					t.Fatalf("row %d: %+v, event %+v", i, r, pub.added[i])
				}
			}
		})
	}
}
