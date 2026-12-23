package geored

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// The display name (TS 29.228 Annex B.2.1) is provisioned data: a change, and
// its removal, reach the peer.
func TestGeoredIMSDisplayName(t *testing.T) {
	ctx := context.Background()
	b := newShNode(t, "b", 42)
	for _, name := range []*string{sp("Test Name"), sp("Other"), nil} {
		raw, err := json.Marshal(models.IMSSubscriber{IMSSubscriberID: 7, MSISDN: geoMSISDN, DisplayName: name})
		if err != nil {
			t.Fatal(err)
		}
		applyOAMRecord(ctx, b, EventIMSSubPut, raw)
		got, err := b.GetIMSSubscriberByMSISDN(ctx, geoMSISDN)
		if err != nil {
			t.Fatal(err)
		}
		if (got.DisplayName == nil) != (name == nil) || (name != nil && *got.DisplayName != *name) {
			t.Fatalf("display name = %v, want %v", got.DisplayName, name)
		}
	}
}
