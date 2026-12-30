package sh

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// templateWithoutTel is identityTemplate without the tel URI's PublicIdentity.
func templateWithoutTel(t *testing.T) string {
	t.Helper()
	i := strings.Index(identityTemplate, "tel:+{msisdn}")
	if i < 0 {
		t.Fatal("identityTemplate has no tel:+{msisdn}")
	}
	start := strings.LastIndex(identityTemplate[:i], "<PublicIdentity>")
	end := i + strings.Index(identityTemplate[i:], "</PublicIdentity>") + len("</PublicIdentity>")
	return identityTemplate[:start] + identityTemplate[end:]
}

func deletedDoc(identity string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><Extension><Extension><DeletedIdentities><IMSPublicIdentity>` +
		identity + `</IMSPublicIdentity></DeletedIdentities></Extension></Extension></Sh-Data>`
}

func remaining(store *repoStore) string {
	var out []string
	for _, s := range store.subs {
		out = append(out, s.OriginHost+" "+s.UserIdentity+" "+s.ServiceIndication)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// TS 29.328 §6.1.4.1, Annex C.1: an iFC profile change that removes one
// Public Identity is told, in DeletedIdentities, to each AS with an active
// subscription under it: once per AS for several Service-Indications, with
// the Private Identity it gave, not after the subscription expired. The
// subscriptions under it are deleted, here and on the GeoRed peers; those
// under other identities, and the data, stay.
func TestNotifyPublicIdentitiesRemoved(t *testing.T) {
	store := storeWithTwoServiceIndications()
	h := newShTestHandlers(store)
	pub := &shPub{}
	h.pub = pub
	sent := capturePNR(h)
	subscribe := func(host, identity string, sis []string, more ...*diam.AVP) {
		t.Helper()
		for _, si := range sis {
			req := withOriginHost(buildSNR(identity, SubsReqTypeSubscribe, si), host)
			for _, a := range more {
				req.AddAVP(a)
			}
			requireResultCode(t, snr(t, h, req), diam.Success)
		}
	}
	var sis []string
	for si := range store.rows {
		sis = append(sis, si)
	}
	exp := time.Now().Add(time.Hour)
	subscribe("as1.test.net", testTelPlus, sis, diam.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(testPrivate)))
	subscribe("as2.test.net", testIMPUPlus, []string{testSI})
	subscribe("as3.test.net", testTelPlus, []string{testSI}, diam.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(exp)))
	h.now = func() time.Time { return exp.Add(time.Second) }
	pub.subs = nil

	sub := store.byMSISDN[testMSISDN]
	before := &models.IFCProfile{IFCProfileID: 1, XMLData: identityTemplate}
	after := &models.IFCProfile{IFCProfileID: 1, XMLData: templateWithoutTel(t)}
	h.NotifyPublicIdentitiesRemoved(context.Background(), sub, sub, before, before, true)
	if len(*sent) != 0 || len(store.subs) != len(sis)+2 {
		t.Fatalf("unchanged profile: Sh-Notifs %+v, subscriptions %s", *sent, remaining(store))
	}
	h.NotifyPublicIdentitiesRemoved(context.Background(), sub, sub, before, after, true)

	if len(*sent) != 1 {
		t.Fatalf("Sh-Notifs %+v, want 1", *sent)
	}
	if p := (*sent)[0]; p.destHost != "as1.test.net" || p.publicIdentity != testTelPlus || p.userName == nil ||
		*p.userName != testPrivate || p.userData != deletedDoc(testTelPlus) {
		t.Fatalf("Sh-Notif %+v", p)
	}
	if got, want := remaining(store), "as2.test.net "+testIMPUPlus+" "+testSI; got != want {
		t.Fatalf("subscriptions %q, want %q", got, want)
	}
	if len(store.rows) != len(sis) {
		t.Fatalf("repository data removed: %v", store.rows)
	}
	if len(pub.subs) != len(sis)+1 {
		t.Fatalf("replicated %+v", pub.subs)
	}
	for _, e := range pub.subs {
		if !e.Deleted || e.MSISDN != testMSISDN || e.UserIdentity != testTelPlus || !e.LastModified.Equal(h.now()) {
			t.Fatalf("replicated %+v", e)
		}
	}
}

// Another MSISDN removes the identities built from it, and one that is not in
// the profile but found the subscriber by its MSISDN; not the identity built
// from the IMSI. replicate false (a restore) publishes nothing.
func TestNotifyPublicIdentitiesRemovedMSISDN(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	pub := &shPub{}
	h.pub = pub
	sent := capturePNR(h)
	other := "tel:" + testMSISDN // without "+", not in the profile
	for _, id := range []string{testTelPlus, testIMPUIMSI, other} {
		requireResultCode(t, snr(t, h, buildSNR(id, SubsReqTypeSubscribe, testSI)), diam.Success)
	}
	pub.subs = nil
	before := *store.byMSISDN[testMSISDN]
	after := before
	ifc := &models.IFCProfile{IFCProfileID: 1, XMLData: identityTemplate}

	// Still the same MSISDN: the identity outside the profile stays too.
	h.NotifyPublicIdentitiesRemoved(context.Background(), &before, &after, ifc, ifc, false)
	if len(*sent) != 0 || len(store.subs) != 3 {
		t.Fatalf("unchanged: Sh-Notifs %+v, subscriptions %s", *sent, remaining(store))
	}
	after.MSISDN = "15550199"
	h.NotifyPublicIdentitiesRemoved(context.Background(), &before, &after, ifc, ifc, false)
	var got []string
	for _, p := range *sent {
		if p.userData != deletedDoc(p.publicIdentity) {
			t.Fatalf("User-Data %s", p.userData)
		}
		got = append(got, p.publicIdentity)
	}
	if len(got) != 2 || got[0] != testTelPlus || got[1] != other {
		t.Fatalf("Sh-Notifs for %q", got)
	}
	if len(store.subs) != 1 || store.subs[0].UserIdentity != testIMPUIMSI {
		t.Fatalf("subscriptions %s", remaining(store))
	}
	if len(pub.subs) != 0 {
		t.Fatalf("replicated %+v", pub.subs)
	}
}

// The peers get the deletions under the new MSISDN: they have applied the
// change of the subscriber by then.
func TestNotifyPublicIdentitiesRemovedReplicatesNewMSISDN(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	pub := &shPub{}
	h.pub = pub
	capturePNR(h)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)), diam.Success)
	pub.subs = nil
	before := *store.byMSISDN[testMSISDN]
	after := before
	after.MSISDN = "15550199"
	ifc := &models.IFCProfile{IFCProfileID: 1, XMLData: identityTemplate}
	h.NotifyPublicIdentitiesRemoved(context.Background(), &before, &after, ifc, ifc, true)
	if len(pub.subs) != 1 || !pub.subs[0].Deleted || pub.subs[0].MSISDN != after.MSISDN || pub.subs[0].UserIdentity != testTelPlus {
		t.Fatalf("replicated %+v", pub.subs)
	}
}

// An iFC profile that cannot be read removes nothing.
func TestNotifyPublicIdentitiesRemovedUnreadableProfile(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)), diam.Success)
	sub := store.byMSISDN[testMSISDN]
	h.NotifyPublicIdentitiesRemoved(context.Background(), sub, sub,
		&models.IFCProfile{XMLData: identityTemplate}, &models.IFCProfile{XMLData: "<PublicIdentity>"}, true)
	if len(*sent) != 0 || len(store.subs) != 1 {
		t.Fatalf("Sh-Notifs %+v, subscriptions %s", *sent, remaining(store))
	}
}
