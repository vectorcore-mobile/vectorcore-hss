package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func shSub(subID int, si, host, identity string) *models.ShSubscription {
	return &models.ShSubscription{IMSSubscriberID: subID, DataReference: 0, ServiceIndication: si,
		OriginHost: host, OriginRealm: "test.net", UserIdentity: identity}
}

// One row per subscriber, Data-Reference, Service-Indication, AS and User
// Identity; a second subscribe replaces realm, Private Identity and expiry
// (TS 29.328 §6.1.3.1 step 4). Origin-Hosts are stored lower case without
// a trailing dot.
func TestUpsertShSubscription(t *testing.T) { checkUpsertShSubscription(t, newTestStore(t)) }

func checkUpsertShSubscription(t *testing.T, s *Store) {
	ctx := context.Background()
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := s.UpsertShSubscription(ctx, shSub(1, "MMTEL-Services", "AS1.test.net.", "tel:+15550100")); err != nil {
		t.Fatal(err)
	}
	again := shSub(1, "MMTEL-Services", "as1.test.net", "tel:+15550100")
	again.ExpiryTime = &exp
	name := "001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
	again.UserName = &name
	if err := s.UpsertShSubscription(ctx, again); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertShSubscription(ctx, shSub(1, "MMTEL-Services", "as1.test.net", "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertShSubscription(ctx, shSub(1, "OTHER", "as1.test.net", "tel:+15550100")); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListShSubscriptions(ctx, 1, 0, "MMTEL-Services")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("subscriptions %+v, want 2", got)
	}
	g := got[0]
	if g.OriginHost != "as1.test.net" || g.ExpiryTime == nil || !g.ExpiryTime.Equal(exp) || g.UserName == nil || *g.UserName != name {
		t.Fatalf("replaced subscription %+v", g)
	}

	// Unsubscribe: one AS and identity; an absent one is no error.
	if err := s.DeleteShSubscription(ctx, 1, 0, "MMTEL-Services", "AS1.TEST.NET", "tel:+15550100"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteShSubscription(ctx, 1, 0, "MMTEL-Services", "as9.test.net", "tel:+15550100"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListShSubscriptions(ctx, 1, 0, "MMTEL-Services"); len(got) != 1 || got[0].UserIdentity == "tel:+15550100" {
		t.Fatalf("after unsubscribe %+v", got)
	}
}

// The deletes used by Sh-Notif: by data (removed repository data), by AS and
// identity (PNA user unknown), by ID (expired, unauthorized realm).
func TestDeleteShSubscriptions(t *testing.T) { checkDeleteShSubscriptions(t, newTestStore(t)) }

func checkDeleteShSubscriptions(t *testing.T, s *Store) {
	ctx := context.Background()
	for _, sub := range []*models.ShSubscription{
		shSub(1, "A", "as1.test.net", "tel:+15550100"),
		shSub(1, "B", "as1.test.net", "tel:+15550100"),
		shSub(1, "A", "as2.test.net", "tel:+15550100"),
		shSub(1, "B", "as2.test.net", "sip:+15550100@test.net"),
		shSub(2, "A", "as2.test.net", "tel:+15550101"),
	} {
		if err := s.UpsertShSubscription(ctx, sub); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteShSubscriptionsForData(ctx, 1, 0, "A"); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteShSubscriptionsOfAS(ctx, "AS1.test.net.", "tel:+15550100")
	if err != nil || n != 1 {
		t.Fatalf("DeleteShSubscriptionsOfAS: %d, %v", n, err)
	}
	all, _ := s.ListAllShSubscriptions(ctx)
	if len(all) != 2 || all[0].UserIdentity != "sip:+15550100@test.net" || all[1].IMSSubscriberID != 2 {
		t.Fatalf("left %+v", all)
	}
	if err := s.DeleteShSubscriptionsByID(ctx, []int{all[0].ShSubscriptionID}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteShSubscriptionsByID(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if all, _ = s.ListAllShSubscriptions(ctx); len(all) != 1 || all[0].IMSSubscriberID != 2 {
		t.Fatalf("left %+v", all)
	}
}

// Deleting an IMS subscriber deletes its subscriptions, and only its.
func TestDeleteIMSSubscriberDeletesShSubscriptions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	var ids []int
	for _, sub := range []*models.IMSSubscriber{{MSISDN: "15550100"}, {MSISDN: "15550101"}} {
		if err := s.db.Create(sub).Error; err != nil {
			t.Fatal(err)
		}
		ids = append(ids, sub.IMSSubscriberID)
		if err := s.UpsertShSubscription(ctx, shSub(sub.IMSSubscriberID, "A", "as1.test.net", "tel:+"+sub.MSISDN)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteIMSSubscriberByMSISDN(ctx, "15550100"); err != nil {
		t.Fatal(err)
	}
	all, _ := s.ListAllShSubscriptions(ctx)
	if len(all) != 1 || all[0].IMSSubscriberID != ids[1] {
		t.Fatalf("left %+v", all)
	}
}

// The same checks on PostgreSQL (ON CONFLICT on the five-column key), run
// only with HSS_TEST_POSTGRES_DSN set: a throwaway test database, never
// production (it drops and recreates sh_subscription).
func TestShSubscriptionsPostgres(t *testing.T) {
	dsn := os.Getenv("HSS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("HSS_TEST_POSTGRES_DSN not set")
	}
	db, err := gorm.Open(pgdriver.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	reset := func() {
		if err := db.Migrator().DropTable(&models.ShSubscription{}); err != nil {
			t.Fatal(err)
		}
		if err := db.AutoMigrate(&models.ShSubscription{}); err != nil {
			t.Fatal(err)
		}
	}
	s := New(db, 2)
	reset()
	checkUpsertShSubscription(t, s)
	reset()
	checkDeleteShSubscriptions(t, s)
	reset()
	checkShSubscriptionsBatch(t, s)
}

// Several Service-Indications in one Sh-Subs-Notif (Notif-Eff, TS 29.328
// §6.1.3.1 step 8): stored and removed in one statement each; a stored one
// is replaced, others of the AS stay.
func TestShSubscriptionsBatch(t *testing.T) { checkShSubscriptionsBatch(t, newTestStore(t)) }

func checkShSubscriptionsBatch(t *testing.T, s *Store) {
	ctx := context.Background()
	if err := s.UpsertShSubscription(ctx, shSub(1, "A", "as1.test.net", "tel:+15550100")); err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	batch := []*models.ShSubscription{
		shSub(1, "A", "AS1.test.net.", "tel:+15550100"),
		shSub(1, "B", "as1.test.net", "tel:+15550100"),
		shSub(1, "C", "as1.test.net", "tel:+15550100"),
	}
	for _, b := range batch {
		b.ExpiryTime = &exp
	}
	if err := s.UpsertShSubscriptions(ctx, batch); err != nil {
		t.Fatal(err)
	}
	for _, si := range []string{"A", "B", "C"} {
		got, err := s.ListShSubscriptions(ctx, 1, 0, si)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].OriginHost != "as1.test.net" || got[0].ExpiryTime == nil || !got[0].ExpiryTime.Equal(exp) {
			t.Fatalf("%s: subscriptions %+v", si, got)
		}
	}
	if err := s.UpsertShSubscriptions(ctx, nil); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteShSubscriptions(ctx, 1, 0, []string{"A", "C", "absent"}, "AS1.TEST.NET", "tel:+15550100"); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListAllShSubscriptions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ServiceIndication != "B" {
		t.Fatalf("after unsubscribe %+v", all)
	}
}

// Every subscription to one subscriber's data, whatever its
// Service-Indication, and none of another subscriber's.
func TestListShSubscriptionsOfSubscriber(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.UpsertShSubscriptions(ctx, []*models.ShSubscription{
		shSub(1, "A", "as1.test.net", "tel:+15550100"),
		shSub(1, "B", "as2.test.net", "tel:+15550100"),
		shSub(2, "A", "as1.test.net", "tel:+15550101"),
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListShSubscriptionsOfSubscriber(ctx, 1)
	if err != nil || len(got) != 2 || got[0].ServiceIndication != "A" || got[1].ServiceIndication != "B" {
		t.Fatalf("got %+v, %v", got, err)
	}
}
