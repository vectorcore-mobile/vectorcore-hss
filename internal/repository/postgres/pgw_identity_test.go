package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func strp(s string) *string { return &s }

func TestPGWIdentityUpsertGetListDelete(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	if _, err := s.GetPGWIdentity(ctx, 7, "ims"); err != repository.ErrNotFound {
		t.Fatalf("get before insert: err=%v, want ErrNotFound", err)
	}

	if err := s.UpsertPGWIdentity(ctx, &models.PGWIdentity{
		SubscriberID:      7,
		APN:               "IMS.mnc435.mcc311.gprs",
		MIPHomeAgentHost:  strp("pgw1.epc.example.org"),
		MIPHomeAgentRealm: strp("epc.example.org"),
		Source:            models.PGWIdentitySourceSWxPGWUpdate,
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}

	got, err := s.GetPGWIdentity(ctx, 7, "ims")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.APN != "ims" || *got.MIPHomeAgentHost != "pgw1.epc.example.org" || got.UpdatedAt.IsZero() {
		t.Fatalf("unexpected record: %+v", got)
	}

	// Second upsert for the same (subscriber, APN) replaces the identity.
	if err := s.UpsertPGWIdentity(ctx, &models.PGWIdentity{
		SubscriberID:     7,
		APN:              "Ims",
		MIPHomeAgentHost: strp("pgw2.epc.example.org"),
		MIPHomeAgentIPv4: strp("10.0.0.2"),
		Source:           models.PGWIdentitySourceS6aNOR,
	}); err != nil {
		t.Fatalf("upsert 2: %v", err)
	}
	if err := s.UpsertPGWIdentity(ctx, &models.PGWIdentity{
		SubscriberID: 7, APN: "internet", MIPHomeAgentIPv4: strp("10.0.0.9"), Source: models.PGWIdentitySourceS6aNOR,
	}); err != nil {
		t.Fatalf("upsert internet: %v", err)
	}

	list, err := s.ListPGWIdentitiesBySubscriber(ctx, 7)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 || list[0].APN != "ims" || list[1].APN != "internet" {
		t.Fatalf("list = %+v, want ims, internet", list)
	}
	if *list[0].MIPHomeAgentHost != "pgw2.epc.example.org" || list[0].MIPHomeAgentRealm != nil ||
		list[0].Source != models.PGWIdentitySourceS6aNOR {
		t.Fatalf("ims not replaced: %+v", list[0])
	}

	if err := s.DeletePGWIdentity(ctx, 7, "IMS"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.GetPGWIdentity(ctx, 7, "ims"); err != repository.ErrNotFound {
		t.Fatalf("get after delete: err=%v, want ErrNotFound", err)
	}
	if _, err := s.GetPGWIdentity(ctx, 7, "internet"); err != nil {
		t.Fatalf("other APN removed by delete: %v", err)
	}
}

func TestUpdateServingAAASetAndClear(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.db.Create(&models.Subscriber{IMSI: "311435300070599", DefaultAPN: 1, APNList: "1"}).Error; err != nil {
		t.Fatalf("create subscriber: %v", err)
	}
	now := time.Now().UTC()
	if err := s.UpdateServingAAA(ctx, "311435300070599", &repository.ServingAAAUpdate{
		ServingAAA: strp("aaa01.epc.example.org"), Realm: strp("epc.example.org"), Timestamp: &now,
	}); err != nil {
		t.Fatalf("set: %v", err)
	}
	sub, err := s.GetSubscriberByIMSI(ctx, "311435300070599")
	if err != nil || sub.ServingAAA == nil || *sub.ServingAAA != "aaa01.epc.example.org" || *sub.ServingAAARealm != "epc.example.org" {
		t.Fatalf("after set: %+v err=%v", sub, err)
	}
	if err := s.UpdateServingAAA(ctx, "311435300070599", &repository.ServingAAAUpdate{}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	sub, err = s.GetSubscriberByIMSI(ctx, "311435300070599")
	if err != nil || sub.ServingAAA != nil || sub.ServingAAARealm != nil || sub.ServingAAATimestamp != nil {
		t.Fatalf("after clear: %+v err=%v", sub, err)
	}
}

func TestUpsertPGWIdentityKeepsGivenUpdatedAt(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	origin := time.Date(2026, 11, 30, 20, 29, 0, 0, time.UTC)
	if err := s.UpsertPGWIdentity(ctx, &models.PGWIdentity{SubscriberID: 1, APN: "ims", MIPHomeAgentHost: strp("pgw"), Source: "swx_pgw_update", UpdatedAt: origin}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertPGWIdentity(ctx, &models.PGWIdentity{SubscriberID: 1, APN: "internet", MIPHomeAgentHost: strp("pgw"), Source: "s6a_nor"}); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListAllPGWIdentities(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("list all = %+v err=%v", all, err)
	}
	ims, _ := s.GetPGWIdentity(ctx, 1, "ims")
	inet, _ := s.GetPGWIdentity(ctx, 1, "internet")
	if !ims.UpdatedAt.Equal(origin) || time.Since(inet.UpdatedAt) > time.Minute {
		t.Fatalf("updated_at ims=%v internet=%v", ims.UpdatedAt, inet.UpdatedAt)
	}
}
