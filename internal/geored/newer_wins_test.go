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

// setAll stores name as every serving node and as the S-CSCF and P-CSCF, as
// this node's own change at ts.
func setAll(t *testing.T, st *postgres.Store, name string, ts *time.Time) {
	t.Helper()
	ctx := context.Background()
	state := models.IMSRegStateRegistered
	info := []byte(name)
	for _, err := range []error{
		st.UpdateServingMME(ctx, geoIMSI, &repository.ServingMMEUpdate{ServingMME: &name, Timestamp: ts}),
		st.UpdateServingSGSN(ctx, geoIMSI, &repository.ServingSGSNUpdate{ServingSGSN: &name, Timestamp: ts}),
		st.UpdateServingVLR(ctx, geoIMSI, &repository.ServingVLRUpdate{ServingVLR: &name, Timestamp: ts}),
		st.UpdateServingMSC(ctx, geoIMSI, &repository.ServingMSCUpdate{ServingMSC: &name, Timestamp: ts}),
		st.UpdateIMSSCSCF(ctx, geoMSISDN, &repository.IMSSCSCFUpdate{SCSCF: &name, Timestamp: ts, RegState: &state, RestorationInfo: &info}),
		st.UpdateIMSPCSCF(ctx, geoMSISDN, &repository.IMSPCSCFUpdate{PCSCF: &name, Timestamp: ts}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func requireAll(t *testing.T, st *postgres.Store, want string) {
	t.Helper()
	ctx := context.Background()
	sub, err := st.GetSubscriberByIMSI(ctx, geoIMSI)
	if err != nil {
		t.Fatal(err)
	}
	ims, err := st.GetIMSSubscriberByMSISDN(ctx, geoMSISDN)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]*string{"MME": sub.ServingMME, "SGSN": sub.ServingSGSN, "VLR": sub.ServingVLR,
		"MSC": sub.ServingMSC, "S-CSCF": ims.SCSCF, "P-CSCF": ims.PCSCF} {
		got := ""
		if v != nil {
			got = *v
		}
		if got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if string(ims.SCSCFRestorationInfo) != want {
		t.Errorf("restoration information = %q, want %q", ims.SCSCFRestorationInfo, want)
	}
}

func snapshotOf(t *testing.T, st *postgres.Store) *Snapshot {
	t.Helper()
	snap, err := BuildSnapshot(context.Background(), st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	var out Snapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.ServingMMEs) != 1 || len(out.ServingSGSNs) != 1 || len(out.ServingVLRs) != 1 ||
		len(out.ServingMSCs) != 1 || len(out.IMSSCSCFs) != 1 || len(out.IMSPCSCFs) != 1 {
		t.Fatalf("snapshot incomplete: %s", raw)
	}
	return &out
}

// A peer's entry replaces the stored one by timestamp: a snapshot only when it
// is newer, an event unless the stored one is newer.
func TestGeoredNewerWins(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 500000000, time.UTC)
	at := func(d time.Duration) *time.Time { v := base.Add(d); return &v }
	// The same instants in local time, as a node outside UTC stamps them.
	zone := time.FixedZone("test", -7*3600)
	local := func(d time.Duration) *time.Time { v := base.Add(d).In(zone); return &v }

	for _, tc := range []struct {
		name            string
		stored, peer    *time.Time
		snapshot, event string
	}{
		{"older", at(0), at(-time.Hour), "current", "current"},
		{"older by less than a second", at(0), at(-time.Millisecond), "current", "current"},
		{"equal", at(0), at(0), "current", "peer"},
		{"newer", at(0), at(time.Millisecond), "peer", "peer"},
		{"peer without timestamp", at(0), nil, "current", "current"},
		{"none stored", nil, at(0), "peer", "peer"},
		{"no timestamps", nil, nil, "peer", "peer"},
		{"stored in local time, older", local(0), at(-time.Hour), "current", "current"},
		{"stored in local time, newer", local(0), at(time.Hour), "peer", "peer"},
		{"peer in local time, older", at(0), local(-time.Hour), "current", "current"},
		{"peer in local time, newer", at(0), local(time.Hour), "peer", "peer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			a := newShNode(t, "a", 1)
			setAll(t, a, "peer", tc.peer)
			snap := snapshotOf(t, a)

			b := newShNode(t, "b", 42)
			setAll(t, b, "current", tc.stored)
			m := &Manager{store: b, log: zap.NewNop()}
			if err := m.applySnapshot(ctx, snap); err != nil {
				t.Fatal(err)
			}
			requireAll(t, b, tc.snapshot)

			c := newShNode(t, "c", 43)
			setAll(t, c, "current", tc.stored)
			for _, e := range []Event{
				newEvent(EventServingMME, snap.ServingMMEs[0]),
				newEvent(EventServingSGSN, snap.ServingSGSNs[0]),
				newEvent(EventServingVLR, snap.ServingVLRs[0]),
				newEvent(EventServingMSC, snap.ServingMSCs[0]),
				newEvent(EventIMSSCSCF, snap.IMSSCSCFs[0]),
				newEvent(EventIMSPCSCF, snap.IMSPCSCFs[0]),
			} {
				applyEvent(ctx, c, wire(t, e), zap.NewNop(), nil)
			}
			requireAll(t, c, tc.event)
		})
	}
}

// A purge clears the peer's entry, and an older snapshot does not bring it back.
func TestGeoredPurgeIsNotUndone(t *testing.T) {
	ctx := context.Background()
	registered := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	purged := registered.Add(time.Hour)

	a := newShNode(t, "a", 1)
	setAll(t, a, "old", &registered)
	stale := snapshotOf(t, a)

	b := newShNode(t, "b", 42)
	setAll(t, b, "old", &registered)
	for _, e := range []Event{
		newEvent(EventServingMME, PayloadServingMME{IMSI: geoIMSI, Timestamp: &purged}),
		newEvent(EventServingVLR, PayloadServingVLR{IMSI: geoIMSI, Timestamp: &purged}),
		newEvent(EventServingMSC, PayloadServingMSC{IMSI: geoIMSI, Timestamp: &purged}),
	} {
		applyEvent(ctx, b, wire(t, e), zap.NewNop(), nil)
	}
	m := &Manager{store: b, log: zap.NewNop()}
	if err := m.applySnapshot(ctx, stale); err != nil {
		t.Fatal(err)
	}
	sub, err := b.GetSubscriberByIMSI(ctx, geoIMSI)
	if err != nil {
		t.Fatal(err)
	}
	if sub.ServingMME != nil || sub.ServingVLR != nil || sub.ServingMSC != nil {
		t.Fatalf("purge undone: MME=%v VLR=%v MSC=%v", sub.ServingMME, sub.ServingVLR, sub.ServingMSC)
	}
}
