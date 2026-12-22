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

// setClearable stores name (nil: cleared) as this node's own change at ts, for
// the entries a purge or deregistration clears.
func setClearable(t *testing.T, st *postgres.Store, name *string, ts time.Time) {
	t.Helper()
	ctx := context.Background()
	state, registered, info := models.IMSRegStateRegistered, true, []byte("info")
	if name == nil {
		state, registered, info = models.IMSRegStateNotRegistered, false, []byte{}
	}
	for _, err := range []error{
		st.UpdateServingMME(ctx, geoIMSI, &repository.ServingMMEUpdate{ServingMME: name, Timestamp: &ts, MMERegisteredForSMS: &registered}),
		st.UpdateServingVLR(ctx, geoIMSI, &repository.ServingVLRUpdate{ServingVLR: name, Timestamp: &ts}),
		st.UpdateServingMSC(ctx, geoIMSI, &repository.ServingMSCUpdate{ServingMSC: name, Timestamp: &ts}),
		st.UpdateServingAAA(ctx, geoIMSI, &repository.ServingAAAUpdate{ServingAAA: name, Timestamp: &ts}),
		st.UpdateIMSSCSCF(ctx, geoMSISDN, &repository.IMSSCSCFUpdate{SCSCF: name, Timestamp: &ts, RegState: &state, RestorationInfo: &info}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// overWire builds the snapshot of st as a peer receives it.
func overWire(t *testing.T, st *postgres.Store) *Snapshot {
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
	return &out
}

func requireClearable(t *testing.T, st *postgres.Store, want string) {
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
	for k, v := range map[string]*string{"MME": sub.ServingMME, "VLR": sub.ServingVLR, "MSC": sub.ServingMSC,
		"AAA": sub.ServingAAA, "S-CSCF": ims.SCSCF} {
		got := ""
		if v != nil {
			got = *v
		}
		if got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	state, info := models.IMSRegStateRegistered, "info"
	if want == "" {
		state, info = models.IMSRegStateNotRegistered, ""
	}
	if ims.SCSCFRegState == nil || *ims.SCSCFRegState != state || string(ims.SCSCFRestorationInfo) != info {
		t.Errorf("registration state %v, restoration information %q, want %d, %q", ims.SCSCFRegState, ims.SCSCFRestorationInfo, state, info)
	}
	if got := sub.MMERegisteredForSMS != nil && *sub.MMERegisteredForSMS; got != (want != "") {
		t.Errorf("registered for SMS = %v", got)
	}
}

// A purge or deregistration whose event a peer missed reaches it with the
// snapshot, unless the peer has a newer registration. The peer's own snapshot
// does not bring the entry back.
func TestGeoredSnapshotCarriesClearedEntries(t *testing.T) {
	ctx := context.Background()
	registered := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cleared := registered.Add(time.Hour)
	again := cleared.Add(time.Hour)

	a := newShNode(t, "a", 1)
	setClearable(t, a, sp("old"), registered)
	stale := overWire(t, a)
	setClearable(t, a, nil, cleared)
	snap := overWire(t, a)

	// Older nodes apply these lists without comparing timestamps.
	if n := len(snap.ServingMMEs) + len(snap.ServingVLRs) + len(snap.ServingMSCs) + len(snap.ServingAAAs) + len(snap.IMSSCSCFs); n != 0 {
		t.Fatalf("%d cleared entries in the lists of older nodes", n)
	}
	c := snap.Cleared
	if len(c.ServingMMEs) != 1 || len(c.ServingVLRs) != 1 || len(c.ServingMSCs) != 1 || len(c.ServingAAAs) != 1 || len(c.IMSSCSCFs) != 1 {
		t.Fatalf("cleared = %+v", c)
	}

	apply := func(st *postgres.Store, s *Snapshot) {
		t.Helper()
		if err := (&Manager{store: st, log: zap.NewNop()}).applySnapshot(ctx, s); err != nil {
			t.Fatal(err)
		}
	}

	missed := newShNode(t, "missed", 42)
	setClearable(t, missed, sp("old"), registered)
	apply(missed, snap)
	requireClearable(t, missed, "")

	newer := newShNode(t, "newer", 43)
	setClearable(t, newer, sp("new"), again)
	apply(newer, snap)
	requireClearable(t, newer, "new")

	apply(a, stale)
	requireClearable(t, a, "")
}

// A subscriber that never registered has nothing to clear.
func TestGeoredSnapshotNeverRegisteredIsNotCleared(t *testing.T) {
	c := overWire(t, newShNode(t, "a", 1)).Cleared
	if n := len(c.ServingMMEs) + len(c.ServingVLRs) + len(c.ServingMSCs) + len(c.ServingAAAs) + len(c.IMSSCSCFs); n != 0 {
		t.Fatalf("cleared = %+v", c)
	}
}

// Serving AAA events: an older one is skipped; a clear without a timestamp, as
// older nodes send it, is applied.
func TestGeoredServingAAAEventNewerWins(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	older := at.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		ev   PayloadServingAAA
		want string
	}{
		{"older name", PayloadServingAAA{IMSI: geoIMSI, ServingAAA: sp("old"), Timestamp: &older}, "current"},
		{"older clear", PayloadServingAAA{IMSI: geoIMSI, Timestamp: &older}, "current"},
		{"clear without timestamp", PayloadServingAAA{IMSI: geoIMSI}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newNode(t, "b", 42)
			if err := b.UpdateServingAAA(ctx, geoIMSI, &repository.ServingAAAUpdate{ServingAAA: sp("current"), Timestamp: &at}); err != nil {
				t.Fatal(err)
			}
			applyEvent(ctx, b, wire(t, newEvent(EventServingAAA, tc.ev)), zap.NewNop(), nil)
			sub, err := b.GetSubscriberByIMSI(ctx, geoIMSI)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if sub.ServingAAA != nil {
				got = *sub.ServingAAA
			}
			if got != tc.want {
				t.Fatalf("serving AAA = %q, want %q", got, tc.want)
			}
		})
	}
}
