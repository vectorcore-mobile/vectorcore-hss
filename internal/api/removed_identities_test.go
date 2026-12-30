package api

import (
	"context"
	"reflect"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// TS 29.328 §6.1.4.1: the changes that can remove a Public Identity (another
// MSISDN or iFC profile, an edited iFC profile, a restore) reach the Sh
// application with the state before and after; the restore on this node only.
func TestIdentityChangesReachSh(t *testing.T) {
	s := newTestServer(t)
	fake := &fakeShRepo{}
	s.WithShRepository(fake)
	ctx := context.Background()
	p1, p2 := models.IFCProfile{Name: "one", XMLData: "<a/>"}, models.IFCProfile{Name: "two", XMLData: "<b/>"}
	mustCreate(t, s.db, &p1)
	mustCreate(t, s.db, &p2)
	sub := models.IMSSubscriber{MSISDN: "15550100", IFCProfileID: &p1.IFCProfileID}
	other := models.IMSSubscriber{MSISDN: "15550101", IFCProfileID: &p1.IFCProfileID} // no subscription
	mustCreate(t, s.db, &sub)
	mustCreate(t, s.db, &other)
	mustCreate(t, s.db, &models.ShRepositoryData{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "A", ServiceData: "<d/>"})
	mustCreate(t, s.db, &models.ShSubscription{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "A",
		OriginHost: "as1.test.net", OriginRealm: "test.net", UserIdentity: "tel:+15550100"})
	want := func(calls ...string) {
		t.Helper()
		if !reflect.DeepEqual(fake.identities, calls) {
			t.Fatalf("calls %q, want %q", fake.identities, calls)
		}
		fake.identities = nil
	}
	editProfile := func(name, xml string) {
		t.Helper()
		if _, err := s.updateIFCProfile(ctx, &IFCProfileUpdateInput{ID: p1.IFCProfileID, Body: &models.IFCProfile{Name: name, XMLData: xml}}); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := buildBackup(s.db)
	if err != nil {
		t.Fatal(err)
	}

	editProfile("one", "<c/>")
	want("15550100 <a/> -> 15550100 <c/> true")
	editProfile("renamed", "<c/>")
	want()

	if _, err := s.restore(ctx, doc); err != nil {
		t.Fatal(err)
	}
	want("15550100 <c/> -> 15550100 <a/> false")

	if _, err := s.updateIMSSubscriber(ctx, &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID,
		Body: &models.IMSSubscriber{MSISDN: "15550102", IFCProfileID: &p2.IFCProfileID}}); err != nil {
		t.Fatal(err)
	}
	want("15550100 <a/> -> 15550102 <b/> true")
	if _, err := s.updateIMSSubscriber(ctx, &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID,
		Body: &models.IMSSubscriber{MSISDN: "15550102"}}); err != nil {
		t.Fatal(err)
	}
	want("15550102 <b/> -> 15550102 none true")
}
