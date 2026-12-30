package geored

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

// The last known location of a purged UE (TS 29.272 §5.2.1.3.3), and its
// deletion at the next registration (§5.2.1.1.3), reach a peer by the event
// and by the snapshot.
func TestGeoredPurgeLocation(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)

	a, byEvent, bySnapshot := newNode(t, "a", 1), newNode(t, "event", 42), newNode(t, "snapshot", 43)
	nodes := map[string]*postgres.Store{"origin": a, "event": byEvent, "snapshot": bySnapshot}
	for _, step := range []struct {
		name    string
		payload PayloadServingMME
		tac     string
	}{
		{"registered", PayloadServingMME{ServingMME: sp("mme1.test.net"), Timestamp: &t0, MCC: sp("001"), MNC: sp("01"), TAC: sp("1"), ECI: sp("9"), LocationTimestamp: &t0}, "1"},
		{"purged", PayloadServingMME{Timestamp: &t1, MCC: sp("001"), MNC: sp("01"), TAC: sp("2"), LocationTimestamp: &t1}, "2"},
		{"registered again", PayloadServingMME{ServingMME: sp("mme1.test.net"), Timestamp: &t2, LocationCleared: true}, ""},
	} {
		step.payload.IMSI = geoIMSI
		applyServingMME(ctx, a, step.payload, repository.ReplaceUnlessNewer)
		applyEvent(ctx, byEvent, wire(t, newEvent(EventServingMME, step.payload)), zap.NewNop(), nil)
		if err := (&Manager{store: bySnapshot, log: zap.NewNop()}).applySnapshot(ctx, overWire(t, a)); err != nil {
			t.Fatal(err)
		}
		for name, st := range nodes {
			sub, err := st.GetSubscriberByIMSI(ctx, geoIMSI)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if sub.LastSeenTAC != nil {
				got = *sub.LastSeenTAC
			}
			if got != step.tac || (sub.ServingMME == nil) != (step.payload.ServingMME == nil) {
				t.Fatalf("%s, %s: TAC %q, MME %v; want TAC %q", step.name, name, got, sub.ServingMME, step.tac)
			}
			if step.name != "registered" && sub.LastSeenECI != nil {
				t.Fatalf("%s, %s: ECI of the earlier location kept", step.name, name)
			}
			if step.tac == "" && (sub.LastSeenMCC != nil || sub.LastLocationUpdateTimestamp != nil) {
				t.Fatalf("%s, %s: location not deleted: %+v", step.name, name, sub)
			}
		}
	}
}
