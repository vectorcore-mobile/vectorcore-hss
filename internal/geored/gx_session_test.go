package geored

import (
	"context"
	"reflect"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

const gxSID = "pgw.epc.mnc001.mcc001.3gppnetwork.org;1;2"

func gxPayload(sid, peer string, ts *time.Time) PayloadGxSessionAdd {
	apn, restoration := 2, true
	return PayloadGxSessionAdd{PCRFSessionID: sid, IMSI: geoIMSI, APNID: &apn, APNName: sp("ims"),
		PGWIP: sp("192.0.2.1:3868"), UEIP: sp("10.46.0.26"), PCEFRestoration: &restoration,
		PGWPeer: sp(peer), PGWRealm: sp("epc.mnc001.mcc001.3gppnetwork.org"), UEIPv6Prefix: sp("2001:db8:1:2::/64"),
		IPVersion: 3, Timestamp: ts, AccessInfo: gxAccess()}
}

func gxAccess() models.AccessInfo {
	ipcan, rat := 5, 1004
	return models.AccessInfo{IPCANType: &ipcan, RATType: &rat, ChargingID: sp("00000001"), ChargingAddress: sp("192.0.2.1")}
}

// requireGx checks what an Rx session binding and the Gx RAR need (TS 29.213
// §5.2): the row is found by both addresses and has the PCEF's peer and realm.
func requireGx(t *testing.T, name string, st *postgres.Store, sid, peer string, ts time.Time) {
	t.Helper()
	ctx := context.Background()
	byIP, err := st.GetServingAPNByUEIP(ctx, "10.46.0.26")
	if err != nil {
		t.Fatalf("%s: by IPv4 address: %v", name, err)
	}
	byPrefix, err := st.GetServingAPNByUEIPv6Prefix(ctx, "2001:db8:1:2::/64")
	if err != nil {
		t.Fatalf("%s: by IPv6 prefix: %v", name, err)
	}
	for _, r := range []*models.ServingAPN{byIP, byPrefix} {
		if r.PCRFSessionID == nil || *r.PCRFSessionID != sid || r.ServingPGWPeer == nil || *r.ServingPGWPeer != peer ||
			r.ServingPGWRealm == nil || *r.ServingPGWRealm != "epc.mnc001.mcc001.3gppnetwork.org" || r.IPVersion != 3 ||
			r.ServingPGW == nil || r.PCEFRestoration == nil || !*r.PCEFRestoration ||
			r.ServingPGWTimestamp == nil || !r.ServingPGWTimestamp.Equal(ts) {
			t.Fatalf("%s: got %+v", name, r)
		}
		// What Rx tells the AF about the access (TS 29.214 §4.4.1).
		if !reflect.DeepEqual(r.AccessInfo, gxAccess()) {
			t.Fatalf("%s: access %+v", name, r.AccessInfo)
		}
	}
}

func TestGeoredGxSession(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	owner, byEvent, bySnapshot := newNode(t, "a", 1), newNode(t, "event", 42), newNode(t, "snapshot", 43)
	resync := func(from, to *postgres.Store) {
		t.Helper()
		if err := (&Manager{store: to, log: zap.NewNop()}).applySnapshot(ctx, overWire(t, from)); err != nil {
			t.Fatal(err)
		}
	}
	event := func(to *postgres.Store, p PayloadGxSessionAdd) {
		applyEvent(ctx, to, wire(t, newEvent(EventGxSessionAdd, p)), zap.NewNop(), nil)
	}

	event(owner, gxPayload(gxSID, "pgw", &t0))
	event(byEvent, gxPayload(gxSID, "pgw", &t0))
	resync(owner, bySnapshot)
	requireGx(t, "event", byEvent, gxSID, "pgw", t0)
	requireGx(t, "snapshot", bySnapshot, gxSID, "pgw", t0)

	// A snapshot from a node that has less than the owner (as stored before
	// the peer was replicated) leaves the owner's row alone.
	old := newNode(t, "old", 44)
	apn := 2
	if err := old.UpsertServingAPN(ctx, &models.ServingAPN{SubscriberID: 44, APNID: apn, APNName: "ims", PCRFSessionID: sp(gxSID), UEIP: sp("10.46.0.26")}); err != nil {
		t.Fatal(err)
	}
	resync(old, owner)
	requireGx(t, "owner after the resync", owner, gxSID, "pgw", t0)
	// The other way round the row is completed.
	resync(owner, old)
	requireGx(t, "old row", old, gxSID, "pgw", t0)

	// A newer session of the APN replaces the row, an older one does not.
	event(byEvent, gxPayload("new", "pgw2", &t1))
	resync(byEvent, bySnapshot)
	resync(owner, bySnapshot)
	event(bySnapshot, gxPayload(gxSID, "pgw", &t0))
	requireGx(t, "newer session", bySnapshot, "new", "pgw2", t1)

	// A peer that does not send the time yet: the event's own time counts.
	event(bySnapshot, gxPayload("newest", "pgw3", nil))
	if r, err := bySnapshot.GetServingAPNBySession(ctx, "newest"); err != nil || r.ServingPGWTimestamp == nil {
		t.Fatalf("event without a time: %+v, %v", r, err)
	}
}

// TS 29.212 §4.5.15.1: emergency sessions of UEs that are not subscribers are
// kept apart from each other, found by address and replicated.
func TestGeoredEmergencyGxSession(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	payload := func(sid, ip string, ts *time.Time) PayloadGxSessionAdd {
		p := gxPayload(sid, "pgw", ts)
		p.IMSI, p.NoSubscriber, p.APNName, p.UEIP, p.UEIPv6Prefix = "", true, sp("sos"), sp(ip), nil
		return p
	}
	event := func(to *postgres.Store, e EventType, p any) {
		applyEvent(ctx, to, wire(t, newEvent(e, p)), zap.NewNop(), nil)
	}
	require := func(name string, st *postgres.Store, ip, sid string) {
		t.Helper()
		r, err := st.GetServingAPNByUEIP(ctx, ip)
		if sid == "" {
			if err != repository.ErrNotFound {
				t.Fatalf("%s: %s still there: %+v, %v", name, ip, r, err)
			}
			return
		}
		if err != nil || *r.PCRFSessionID != sid {
			t.Fatalf("%s: %s: %+v, %v, want session %s", name, ip, r, err, sid)
		}
	}
	a, b := newNode(t, "a", 1), newNode(t, "b", 42)
	event(a, EventGxSessionAdd, payload("e1", "10.47.0.1", &t0))
	event(a, EventGxSessionAdd, payload("e2", "10.47.0.2", &t0))
	if err := (&Manager{store: b, log: zap.NewNop()}).applySnapshot(ctx, overWire(t, a)); err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]*postgres.Store{"event": a, "snapshot": b} {
		require(name, st, "10.47.0.1", "e1")
		require(name, st, "10.47.0.2", "e2")
		r, err := st.GetServingAPNBySession(ctx, "e1")
		if err != nil || r.SubscriberID != 0 || r.APNName != "sos" || r.APNID != 2 || *r.ServingPGWPeer != "pgw" || *r.ServingPGWRealm == "" ||
			r.ServingPGW == nil || r.IPVersion != 3 || !*r.PCEFRestoration || !r.ServingPGWTimestamp.Equal(t0) || !reflect.DeepEqual(r.AccessInfo, gxAccess()) {
			t.Fatalf("%s: %+v, %v", name, r, err)
		}
	}

	// The address is used again; the CCR-T of e1 was lost.
	event(a, EventGxSessionAdd, payload("e3", "10.47.0.1", &t1))
	require("address used again", a, "10.47.0.1", "e3")
	if _, err := a.GetServingAPNBySession(ctx, "e1"); err != repository.ErrNotFound {
		t.Fatalf("the old session is still there: %v", err)
	}
	// Then by a subscriber: the newer session has it.
	p := gxPayload(gxSID, "pgw", &t2)
	p.UEIP = sp("10.47.0.1")
	event(a, EventGxSessionAdd, p)
	require("subscriber has the address", a, "10.47.0.1", gxSID)
	event(a, EventGxSessionAdd, payload("e2", "10.46.0.26", &t2))
	require("emergency session is newer", a, "10.46.0.26", "e2")

	event(a, EventGxSessionDel, PayloadGxSessionDel{PCRFSessionID: "e2"})
	require("ended", a, "10.46.0.26", "")
}
