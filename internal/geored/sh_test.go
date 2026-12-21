package geored

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

const geoMSISDN = "15550100"

// newShNode is a node with the IMS subscriber under a node-specific ID, so
// the tests prove replication keys on MSISDN.
func newShNode(t *testing.T, name string, imsSubscriberID int) *postgres.Store {
	t.Helper()
	st := newNode(t, name, imsSubscriberID)
	if err := st.UpsertIMSSubscriber(context.Background(), &models.IMSSubscriber{IMSSubscriberID: imsSubscriberID, MSISDN: geoMSISDN}); err != nil {
		t.Fatal(err)
	}
	return st
}

func repoEvent(t *testing.T, si string, seq int, data *string, at time.Time) Event {
	return wire(t, newEvent(EventShRepositoryData, PayloadShRepositoryData{MSISDN: geoMSISDN, ServiceIndication: si,
		SequenceNumber: seq, ServiceData: data, LastModified: at}))
}

// Repository data: stored on the peer under its own subscriber ID with the
// origin's change time; an older change does not overwrite a newer one; a
// removal deletes the data and the subscriptions to it (as on the origin,
// TS 29.328 §6.1.2.1 step 6).
func TestGeoredShRepositoryData(t *testing.T) {
	ctx := context.Background()
	b := newShNode(t, "b", 42)
	log := zap.NewNop()
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

	applyEvent(ctx, b, repoEvent(t, "MMTEL-Services", 0, sp("<a/>"), t0), log, nil)
	row, err := b.GetShRepositoryData(ctx, 42, "MMTEL-Services")
	if err != nil || row.SequenceNumber != 0 || row.ServiceData != "<a/>" || !row.LastModified.Equal(t0) {
		t.Fatalf("row %+v, %v", row, err)
	}
	applyEvent(ctx, b, repoEvent(t, "MMTEL-Services", 1, sp("<b/>"), t0.Add(time.Second)), log, nil)
	applyEvent(ctx, b, repoEvent(t, "MMTEL-Services", 5, sp("<old/>"), t0.Add(-time.Second)), log, nil)
	if row, _ = b.GetShRepositoryData(ctx, 42, "MMTEL-Services"); row.SequenceNumber != 1 || row.ServiceData != "<b/>" {
		t.Fatalf("after newer and older: %+v", row)
	}

	for _, sub := range []string{"MMTEL-Services", "OTHER"} {
		if err := b.UpsertShSubscription(ctx, &models.ShSubscription{IMSSubscriberID: 42, ServiceIndication: sub,
			OriginHost: "as1.test.net", OriginRealm: "test.net", UserIdentity: "tel:+15550100"}); err != nil {
			t.Fatal(err)
		}
	}
	// An older removal is ignored; a newer one removes data and subscriptions.
	applyEvent(ctx, b, repoEvent(t, "MMTEL-Services", 1, nil, t0), log, nil)
	if _, err := b.GetShRepositoryData(ctx, 42, "MMTEL-Services"); err != nil {
		t.Fatalf("older removal applied: %v", err)
	}
	applyEvent(ctx, b, repoEvent(t, "MMTEL-Services", 2, nil, t0.Add(2*time.Second)), log, nil)
	if _, err := b.GetShRepositoryData(ctx, 42, "MMTEL-Services"); err != repository.ErrNotFound {
		t.Fatalf("removal not applied: %v", err)
	}
	all, _ := b.ListAllShSubscriptions(ctx)
	if len(all) != 1 || all[0].ServiceIndication != "OTHER" {
		t.Fatalf("subscriptions %+v, want OTHER only", all)
	}

	// Unknown MSISDN: nothing.
	applyEvent(ctx, b, wire(t, newEvent(EventShRepositoryData, PayloadShRepositoryData{MSISDN: "15550199",
		ServiceIndication: "X", ServiceData: sp("<x/>"), LastModified: t0})), log, nil)
	if rows, _ := b.ListAllShRepositoryData(ctx); len(rows) != 0 {
		t.Fatalf("rows %+v", rows)
	}
}

// Subscriptions: put, newer wins, delete, and the PNA user-unknown removal.
func TestGeoredShSubscription(t *testing.T) {
	ctx := context.Background()
	b := newShNode(t, "b", 42)
	log := zap.NewNop()
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	exp := t0.Add(time.Hour)
	put := PayloadShSubscription{MSISDN: geoMSISDN, ServiceIndication: "MMTEL-Services", OriginHost: "as1.test.net",
		OriginRealm: "test.net", UserIdentity: "tel:+15550100", UserName: sp("001010000000001@ims.mnc001.mcc001.3gppnetwork.org"),
		ExpiryTime: &exp, LastModified: t0}
	applyEvent(ctx, b, wire(t, newEvent(EventShSubscription, put)), log, nil)
	got, err := b.GetShSubscription(ctx, 42, 0, "MMTEL-Services", "as1.test.net", "tel:+15550100")
	if err != nil || got.UserName == nil || got.ExpiryTime == nil || !got.ExpiryTime.Equal(exp) || !got.LastModified.Equal(t0) {
		t.Fatalf("subscription %+v, %v", got, err)
	}

	older := put
	older.Deleted, older.LastModified = true, t0.Add(-time.Second)
	applyEvent(ctx, b, wire(t, newEvent(EventShSubscription, older)), log, nil)
	if _, err := b.GetShSubscription(ctx, 42, 0, "MMTEL-Services", "as1.test.net", "tel:+15550100"); err != nil {
		t.Fatalf("older delete applied: %v", err)
	}
	newer := put
	newer.Deleted, newer.LastModified = true, t0.Add(time.Second)
	applyEvent(ctx, b, wire(t, newEvent(EventShSubscription, newer)), log, nil)
	if _, err := b.GetShSubscription(ctx, 42, 0, "MMTEL-Services", "as1.test.net", "tel:+15550100"); err != repository.ErrNotFound {
		t.Fatalf("delete not applied: %v", err)
	}

	applyEvent(ctx, b, wire(t, newEvent(EventShSubscription, put)), log, nil)
	applyEvent(ctx, b, wire(t, newEvent(EventShSubscriptionsOfAS, PayloadShSubscriptionsOfAS{OriginHost: "as1.test.net",
		UserIdentity: "tel:+15550100"})), log, nil)
	if all, _ := b.ListAllShSubscriptions(ctx); len(all) != 0 {
		t.Fatalf("subscriptions %+v after the AS removal", all)
	}
}

// The snapshot carries both, keyed by MSISDN; applying it on a node with
// another subscriber ID adds them, newer wins, and removes nothing.
func TestGeoredShSnapshot(t *testing.T) {
	ctx := context.Background()
	a := newShNode(t, "a", 7)
	b := newShNode(t, "b", 42)
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	err := a.UpdateShRepositoryData(ctx, 7, "MMTEL-Services", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: 3, ServiceData: "<a/>", LastModified: t0}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.UpsertShSubscription(ctx, &models.ShSubscription{IMSSubscriberID: 7, ServiceIndication: "MMTEL-Services",
		OriginHost: "as1.test.net", OriginRealm: "test.net", UserIdentity: "tel:+15550100", LastModified: t0}); err != nil {
		t.Fatal(err)
	}
	// b holds data a has not: kept.
	err = b.UpdateShRepositoryData(ctx, 42, "LOCAL", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{ServiceData: "<l/>", LastModified: t0}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	snap, err := BuildSnapshot(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.ShRepositoryData) != 1 || snap.ShRepositoryData[0].MSISDN != geoMSISDN || len(snap.ShSubscriptions) != 1 {
		t.Fatalf("snapshot %+v / %+v", snap.ShRepositoryData, snap.ShSubscriptions)
	}
	m := &Manager{store: b, log: zap.NewNop()}
	if err := m.applySnapshot(ctx, wireSnapshot(t, snap)); err != nil {
		t.Fatal(err)
	}
	row, err := b.GetShRepositoryData(ctx, 42, "MMTEL-Services")
	if err != nil || row.SequenceNumber != 3 {
		t.Fatalf("row %+v, %v", row, err)
	}
	if _, err := b.GetShRepositoryData(ctx, 42, "LOCAL"); err != nil {
		t.Fatalf("local data removed by a snapshot: %v", err)
	}
	if _, err := b.GetShSubscription(ctx, 42, 0, "MMTEL-Services", "as1.test.net", "tel:+15550100"); err != nil {
		t.Fatalf("subscription: %v", err)
	}
}

// wireSnapshot sends a snapshot through JSON as GET /geored/v1/snapshot would.
func wireSnapshot(t *testing.T, snap *Snapshot) *Snapshot {
	t.Helper()
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var got Snapshot
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	return &got
}
