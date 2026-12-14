package geored

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

const geoIMSI = "311435300070599"

// newNode returns a store for one HSS node. The subscriber gets a
// node-specific subscriber_id so the tests prove replication keys on IMSI.
func newNode(t *testing.T, name string, subscriberID int) *postgres.Store {
	t.Helper()
	dsn := fmt.Sprintf("file:%s_%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"), name)
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		t.Cleanup(func() { sqlDB.Close() })
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := db.Create(&models.Subscriber{SubscriberID: subscriberID, IMSI: geoIMSI, DefaultAPN: 1, APNList: "1"}).Error; err != nil {
		t.Fatalf("create subscriber: %v", err)
	}
	return postgres.New(db, 2)
}

func sp(s string) *string { return &s }

// wire sends an event through JSON as a peer push would.
func wire(t *testing.T, e Event) Event {
	t.Helper()
	b, err := json.Marshal(Batch{Source: "node-a", Events: []Event{e}})
	if err != nil {
		t.Fatal(err)
	}
	var batch Batch
	if err := json.Unmarshal(b, &batch); err != nil {
		t.Fatal(err)
	}
	return batch.Events[0]
}

func TestGeoredPGWIdentityEvents(t *testing.T) {
	ctx := context.Background()
	b := newNode(t, "b", 77) // node A's subscriber_id would be 1
	log := zap.NewNop()

	origin := time.Date(2026, 11, 30, 20, 29, 0, 0, time.UTC)
	applyEvent(ctx, b, wire(t, newEvent(EventPGWIdentityPut, PGWIdentityPayload(geoIMSI, &models.PGWIdentity{
		SubscriberID:      1,
		APN:               "ims",
		MIPHomeAgentHost:  sp("pgw1.epc.example.org"),
		MIPHomeAgentRealm: sp("epc.example.org"),
		Source:            models.PGWIdentitySourceSWxPGWUpdate,
		UpdatedAt:         origin,
	}))), log, nil)

	got, err := b.GetPGWIdentity(ctx, 77, "ims")
	if err != nil {
		t.Fatalf("identity not replicated: %v", err)
	}
	if *got.MIPHomeAgentHost != "pgw1.epc.example.org" || got.Source != models.PGWIdentitySourceSWxPGWUpdate ||
		!got.UpdatedAt.Equal(origin) {
		t.Fatalf("replicated = %+v", got)
	}

	applyEvent(ctx, b, wire(t, newEvent(EventPGWIdentityDel, PayloadPGWIdentityDel{IMSI: geoIMSI, APN: "IMS"})), log, nil)
	if _, err := b.GetPGWIdentity(ctx, 77, "ims"); err != repository.ErrNotFound {
		t.Fatalf("after del: err=%v, want ErrNotFound", err)
	}

	// Unknown IMSI on this node: ignored.
	applyEvent(ctx, b, wire(t, newEvent(EventPGWIdentityPut, PayloadPGWIdentity{IMSI: "001019999999999", APN: "ims", Source: "s6a_nor"})), log, nil)
	if ids, _ := b.ListAllPGWIdentities(ctx); len(ids) != 0 {
		t.Fatalf("stored for unknown IMSI: %+v", ids)
	}
}

func TestGeoredServingAAAEvents(t *testing.T) {
	ctx := context.Background()
	b := newNode(t, "b", 77)
	log := zap.NewNop()
	now := time.Now().UTC().Truncate(time.Second)

	applyEvent(ctx, b, wire(t, newEvent(EventServingAAA, PayloadServingAAA{
		IMSI: geoIMSI, ServingAAA: sp("aaa01.epc.example.org"), ServingAAARealm: sp("epc.example.org"), Timestamp: &now,
	})), log, nil)
	sub, _ := b.GetSubscriberByIMSI(ctx, geoIMSI)
	if sub.ServingAAA == nil || *sub.ServingAAA != "aaa01.epc.example.org" || *sub.ServingAAARealm != "epc.example.org" {
		t.Fatalf("serving AAA = %v/%v", sub.ServingAAA, sub.ServingAAARealm)
	}

	applyEvent(ctx, b, wire(t, newEvent(EventServingAAA, PayloadServingAAA{IMSI: geoIMSI})), log, nil)
	sub, _ = b.GetSubscriberByIMSI(ctx, geoIMSI)
	if sub.ServingAAA != nil || sub.ServingAAARealm != nil {
		t.Fatalf("serving AAA not cleared: %v", sub.ServingAAA)
	}
}

func TestGeoredSnapshotCarriesNon3GPPStateNewerWins(t *testing.T) {
	ctx := context.Background()
	a := newNode(t, "a", 1)
	b := newNode(t, "b", 77)

	old := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	newer := old.Add(time.Hour)
	aaaTS := newer
	if err := a.UpdateServingAAA(ctx, geoIMSI, &repository.ServingAAAUpdate{ServingAAA: sp("aaa01"), Realm: sp("epc"), Timestamp: &aaaTS}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []models.PGWIdentity{
		{SubscriberID: 1, APN: "ims", MIPHomeAgentHost: sp("pgw-a.epc"), Source: models.PGWIdentitySourceS6aNOR, UpdatedAt: old},
		{SubscriberID: 1, APN: "internet", MIPHomeAgentIPv4: sp("10.0.0.1"), Source: models.PGWIdentitySourceS6aNOR, UpdatedAt: newer},
	} {
		p := p
		if err := a.UpsertPGWIdentity(ctx, &p); err != nil {
			t.Fatal(err)
		}
	}
	// B already has a newer ims identity: the resync must keep it.
	if err := b.UpsertPGWIdentity(ctx, &models.PGWIdentity{SubscriberID: 77, APN: "ims", MIPHomeAgentHost: sp("pgw-b.epc"),
		Source: models.PGWIdentitySourceSWxPGWUpdate, UpdatedAt: newer}); err != nil {
		t.Fatal(err)
	}

	snap, err := BuildSnapshot(ctx, a)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	raw, _ := json.Marshal(snap)
	var got Snapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.ServingAAAs) != 1 || len(got.PGWIdentities) != 2 || got.PGWIdentities[0].IMSI != geoIMSI {
		t.Fatalf("snapshot AAA=%+v PGW=%+v", got.ServingAAAs, got.PGWIdentities)
	}

	m := &Manager{store: b, log: zap.NewNop()}
	if err := m.applySnapshot(ctx, &got); err != nil {
		t.Fatalf("apply: %v", err)
	}

	sub, _ := b.GetSubscriberByIMSI(ctx, geoIMSI)
	if sub.ServingAAA == nil || *sub.ServingAAA != "aaa01" {
		t.Fatalf("serving AAA not applied: %v", sub.ServingAAA)
	}
	ims, _ := b.GetPGWIdentity(ctx, 77, "ims")
	if *ims.MIPHomeAgentHost != "pgw-b.epc" {
		t.Fatalf("older snapshot overwrote newer local ims: %s", *ims.MIPHomeAgentHost)
	}
	internet, err := b.GetPGWIdentity(ctx, 77, "internet")
	if err != nil || *internet.MIPHomeAgentIPv4 != "10.0.0.1" || !internet.UpdatedAt.Equal(newer) {
		t.Fatalf("internet = %+v err=%v", internet, err)
	}

	// Resync of an older AAA must not replace a newer local one.
	later := newer.Add(time.Hour)
	_ = b.UpdateServingAAA(ctx, geoIMSI, &repository.ServingAAAUpdate{ServingAAA: sp("aaa02"), Realm: sp("epc"), Timestamp: &later})
	_ = m.applySnapshot(ctx, &got)
	sub, _ = b.GetSubscriberByIMSI(ctx, geoIMSI)
	if *sub.ServingAAA != "aaa02" {
		t.Fatalf("older snapshot AAA overwrote newer local: %s", *sub.ServingAAA)
	}
}
