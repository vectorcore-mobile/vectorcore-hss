package api

import (
	"context"
	"reflect"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// A PUT that changes the IMSI of a subscriber, or the MSISDN of an IMS
// subscriber, tells the peers the one before; another PUT does not.
func TestUpdatePublishesPreviousKey(t *testing.T) {
	ctx := context.Background()
	s := newTestServer(t)
	g := &georedRec{}
	s.WithGeored(g)
	if err := s.db.Create(&models.Subscriber{SubscriberID: 1, IMSI: "001010000000001", APNList: "1"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Create(&models.IMSSubscriber{IMSSubscriberID: 1, MSISDN: "15550100"}).Error; err != nil {
		t.Fatal(err)
	}
	for _, imsi := range []string{"001010000000001", "001010000000002"} {
		if _, err := s.updateSubscriber(ctx, &SubscriberUpdateInput{ID: 1, Body: &models.Subscriber{IMSI: imsi, APNList: "1"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, msisdn := range []string{"15550100", "15550177"} {
		if _, err := s.updateIMSSubscriber(ctx, &IMSSubscriberUpdateInput{ID: 1, Body: &models.IMSSubscriber{MSISDN: msisdn}}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"subscriber_put/001010000000001", "ims_sub_put/15550100"}; !reflect.DeepEqual(g.rekeys, want) {
		t.Fatalf("rekeys %q, want %q", g.rekeys, want)
	}
	if len(g.puts) != 2 {
		t.Fatalf("puts %q", g.puts)
	}
}
