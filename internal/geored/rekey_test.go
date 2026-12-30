package geored

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func oamPut(t *testing.T, ev EventType, rec any, previousKey string) Event {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	return wire(t, newEvent(ev, PayloadOAMPut{Record: raw, PreviousKey: previousKey}))
}

// Another MSISDN: the peer's record gets it, whether or not it has the same ID
// there, and keeps the S-CSCF and the Sh subscriptions. A repeated event
// changes nothing.
func TestGeoredIMSSubscriberMSISDNChange(t *testing.T) {
	const newMSISDN = "15550177"
	for name, localID := range map[string]int{"same ID": 7, "other ID": 42} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := newShNode(t, "b", localID)
			now := time.Now().UTC()
			if err := b.UpdateIMSSCSCF(ctx, geoMSISDN, &repository.IMSSCSCFUpdate{SCSCF: sp("sip:scscf.test.net"), Timestamp: &now}); err != nil {
				t.Fatal(err)
			}
			if err := b.UpsertShSubscription(ctx, &models.ShSubscription{IMSSubscriberID: localID, OriginHost: "as1.test.net",
				UserIdentity: "tel:+" + geoMSISDN, LastModified: now}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				applyEvent(ctx, b, oamPut(t, EventIMSSubPut, models.IMSSubscriber{IMSSubscriberID: 7, MSISDN: newMSISDN,
					DisplayName: sp("New")}, geoMSISDN), zap.NewNop(), nil)
			}
			got, err := b.GetIMSSubscriberByMSISDN(ctx, newMSISDN)
			if err != nil {
				t.Fatal(err)
			}
			if got.IMSSubscriberID != localID || got.DisplayName == nil || *got.DisplayName != "New" || got.SCSCF == nil {
				t.Fatalf("subscriber %+v", got)
			}
			if _, err := b.GetIMSSubscriberByMSISDN(ctx, geoMSISDN); !errors.Is(err, repository.ErrNotFound) {
				t.Fatalf("still found by the old MSISDN: %v", err)
			}
			// The origin deletes the subscription of the removed identity.
			applyEvent(ctx, b, wire(t, newEvent(EventShSubscription, PayloadShSubscription{MSISDN: newMSISDN,
				OriginHost: "as1.test.net", UserIdentity: "tel:+" + geoMSISDN, LastModified: now.Add(time.Second), Deleted: true})), zap.NewNop(), nil)
			if subs, err := b.ListAllShSubscriptions(ctx); err != nil || len(subs) != 0 {
				t.Fatalf("subscriptions %+v, %v", subs, err)
			}
		})
	}
}

// Another IMSI: the same, with the serving MME; the caches do not hide it.
func TestGeoredSubscriberIMSIChange(t *testing.T) {
	const newIMSI = "001010000000077"
	for name, localID := range map[string]int{"same ID": 7, "other ID": 42} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := newNode(t, "b", localID)
			now := time.Now().UTC()
			if err := b.UpdateServingMME(ctx, geoIMSI, &repository.ServingMMEUpdate{ServingMME: sp("mme1.test.net"), Timestamp: &now}); err != nil {
				t.Fatal(err)
			}
			if _, err := b.GetSubscriberByIMSI(ctx, geoIMSI); err != nil { // fills the cache
				t.Fatal(err)
			}
			applyEvent(ctx, b, oamPut(t, EventSubscriberPut, models.Subscriber{SubscriberID: 7, IMSI: newIMSI, DefaultAPN: 2, APNList: "2"}, geoIMSI), zap.NewNop(), nil)
			got, err := b.GetSubscriberByIMSI(ctx, newIMSI)
			if err != nil {
				t.Fatal(err)
			}
			if got.SubscriberID != localID || got.DefaultAPN != 2 || got.ServingMME == nil {
				t.Fatalf("subscriber %+v", got)
			}
			if _, err := b.GetSubscriberByIMSI(ctx, geoIMSI); !errors.Is(err, repository.ErrNotFound) {
				t.Fatalf("still found by the old IMSI: %v", err)
			}
		})
	}
}

// A change the store refuses is logged as an error.
func TestGeoredOAMErrorIsLogged(t *testing.T) {
	core, logs := observer.New(zap.ErrorLevel)
	b := newNode(t, "b", 7)
	// Without the previous key (an older node): the ID is taken.
	applyEvent(context.Background(), b, oamPut(t, EventSubscriberPut,
		models.Subscriber{SubscriberID: 7, IMSI: "001010000000077", APNList: "1"}, ""), zap.New(core), nil)
	if logs.Len() != 1 {
		t.Fatalf("%d errors logged, want 1", logs.Len())
	}
}
