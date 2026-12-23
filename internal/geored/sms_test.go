package geored

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// The MME's registration for SMS (TS 29.272 §5.2.1.1.3) reaches a peer with the
// serving MME, in an event and in a snapshot, and is cleared by a newer entry
// without one and by a purge.
func TestGeoredMMESMSRegistration(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	later := at.Add(time.Hour)
	yes, no, req := true, false, 1

	a := newNode(t, "a", 1)
	if err := a.UpdateServingMME(ctx, geoIMSI, &repository.ServingMMEUpdate{ServingMME: sp("mme1"), Timestamp: &at,
		MMENumberForMTSMS: sp("15550199"), MMERegisteredForSMS: &yes, SMSRegisterRequest: &req, SMSRegistrationTimestamp: &at}); err != nil {
		t.Fatal(err)
	}
	snap, err := BuildSnapshot(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var peer Snapshot
	if err := json.Unmarshal(raw, &peer); err != nil {
		t.Fatal(err)
	}
	if len(peer.ServingMMEs) != 1 {
		t.Fatalf("serving MMEs = %+v", peer.ServingMMEs)
	}

	requireRegistered := func(s *models.Subscriber) {
		t.Helper()
		if s.MMENumberForMTSMS == nil || *s.MMENumberForMTSMS != "15550199" ||
			s.MMERegisteredForSMS == nil || !*s.MMERegisteredForSMS ||
			s.SMSRegisterRequest == nil || *s.SMSRegisterRequest != req ||
			s.SMSRegistrationTimestamp == nil || !s.SMSRegistrationTimestamp.Equal(at) {
			t.Fatalf("SMS registration not replicated: number %v, registered %v, request %v, time %v",
				s.MMENumberForMTSMS, s.MMERegisteredForSMS, s.SMSRegisterRequest, s.SMSRegistrationTimestamp)
		}
	}

	b := newNode(t, "b", 42)
	if err := (&Manager{store: b, log: zap.NewNop()}).applySnapshot(ctx, &peer); err != nil {
		t.Fatal(err)
	}
	sub, err := b.GetSubscriberByIMSI(ctx, geoIMSI)
	if err != nil {
		t.Fatal(err)
	}
	requireRegistered(sub)

	for name, next := range map[string]PayloadServingMME{
		"MME without SMS": {IMSI: geoIMSI, ServingMME: sp("mme2"), Timestamp: &later},
		"purge":           {IMSI: geoIMSI, Timestamp: &later, MMERegisteredForSMS: &no},
	} {
		t.Run(name, func(t *testing.T) {
			c := newNode(t, "c", 43)
			applyEvent(ctx, c, wire(t, newEvent(EventServingMME, peer.ServingMMEs[0])), zap.NewNop(), nil)
			sub, err := c.GetSubscriberByIMSI(ctx, geoIMSI)
			if err != nil {
				t.Fatal(err)
			}
			if s := sub; s.MMENumberForMTSMS == nil || s.MMERegisteredForSMS == nil || !*s.MMERegisteredForSMS {
				t.Fatalf("SMS registration not replicated by the event: %+v", s)
			}
			applyEvent(ctx, c, wire(t, newEvent(EventServingMME, next)), zap.NewNop(), nil)
			if sub, err = c.GetSubscriberByIMSI(ctx, geoIMSI); err != nil {
				t.Fatal(err)
			}
			if sub.MMENumberForMTSMS != nil || (sub.MMERegisteredForSMS != nil && *sub.MMERegisteredForSMS) ||
				sub.SMSRegisterRequest != nil || sub.SMSRegistrationTimestamp != nil {
				t.Fatalf("SMS registration kept: number %v, registered %v", sub.MMENumberForMTSMS, sub.MMERegisteredForSMS)
			}
		})
	}
}
