package postgres

import (
	"context"
	"testing"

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
