package sh

import (
	"context"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
)

// shPub records the Sh GeoRed events.
type shPub struct {
	geored.NoopTypedPublisher
	data []geored.PayloadShRepositoryData
	subs []geored.PayloadShSubscription
	ofAS []geored.PayloadShSubscriptionsOfAS
}

func (p *shPub) PublishShRepositoryData(e geored.PayloadShRepositoryData) { p.data = append(p.data, e) }
func (p *shPub) PublishShSubscription(e geored.PayloadShSubscription)     { p.subs = append(p.subs, e) }
func (p *shPub) PublishShSubscriptionsOfAS(e geored.PayloadShSubscriptionsOfAS) {
	p.ofAS = append(p.ofAS, e)
}

// SH-5 (Q77 / Q111): the node where a change happens replicates it, keyed by
// MSISDN, with the change time it stored; the Sh-Notif is sent here only.
func TestShChangesArePublished(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	at := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return at }
	pub := &shPub{}
	h.WithGeored(pub)
	sent := capturePNR(h)

	// SNR subscribe, then a PUR from another AS: one Sh-Notif here.
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "AS2.test.net.")), diam.Success)
	if len(pub.subs) != 1 || pub.subs[0].MSISDN != testMSISDN || pub.subs[0].OriginHost != "as2.test.net" ||
		pub.subs[0].UserIdentity != testTelPlus || pub.subs[0].Deleted || !pub.subs[0].LastModified.Equal(at) {
		t.Fatalf("subscription events %+v", pub.subs)
	}
	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", "<x/>"))), diam.Success)
	if len(pub.data) != 1 || pub.data[0].MSISDN != testMSISDN || pub.data[0].SequenceNumber != 4 ||
		pub.data[0].ServiceData == nil || *pub.data[0].ServiceData != "<x/>" || !pub.data[0].LastModified.Equal(at) {
		t.Fatalf("data events %+v", pub.data)
	}
	if row := store.rows[testSI]; !row.LastModified.Equal(at) {
		t.Fatalf("stored change time %v, want the published one", row.LastModified)
	}
	if len(*sent) != 1 {
		t.Fatalf("Sh-Notifs %d, want 1", len(*sent))
	}

	// Unsubscribe.
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeUnsubscribe, testSI), "as2.test.net")), diam.Success)
	if len(pub.subs) != 2 || !pub.subs[1].Deleted || pub.subs[1].OriginHost != "as2.test.net" {
		t.Fatalf("unsubscribe event %+v", pub.subs)
	}

	// A change in the HSS (API / UI) and a removal.
	if _, err := h.ChangeRepositoryData(context.Background(), testSubID, testMSISDN, testSI, 4, nil); err != nil {
		t.Fatal(err)
	}
	if len(pub.data) != 2 || pub.data[1].ServiceData != nil || pub.data[1].SequenceNumber != 5 {
		t.Fatalf("removal event %+v", pub.data)
	}
}
