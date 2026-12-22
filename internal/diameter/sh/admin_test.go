package sh

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// A change in the HSS behaves as an Sh-Update from another entity (TS 29.364
// §5, §8.1; Q116 a): create stores sequence number 0, a change the next one
// (TS 29.328 §6.1.2.1 step 6, 65535 -> 1), each against the number read.
func TestChangeRepositoryData_SequenceNumbers(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	ctx := context.Background()

	row, err := h.ChangeRepositoryData(ctx, testSubID, testMSISDN, "NEW", -1, ptr("<a/>"))
	if err != nil || row == nil || row.SequenceNumber != 0 || row.ServiceData != "<a/>" {
		t.Fatalf("create: %+v, %v", row, err)
	}
	if row, err = h.ChangeRepositoryData(ctx, testSubID, testMSISDN, "NEW", 0, ptr("<b/>")); err != nil || row.SequenceNumber != 1 {
		t.Fatalf("change: %+v, %v", row, err)
	}
	store.rows["NEW"].SequenceNumber = 65535
	if row, err = h.ChangeRepositoryData(ctx, testSubID, testMSISDN, "NEW", 65535, ptr("<c/>")); err != nil || row.SequenceNumber != 1 {
		t.Fatalf("change after 65535: %+v, %v", row, err)
	}
	// An AS still in step with the old number (65535, so it sends 1) is now
	// out of sync and must read again (§6.1.2.1 step 6).
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData("NEW", "1", "<d/>"))), DiameterErrorTransparentDataOutOfSync)
}

// The expected sequence number must still hold, else
// RepositoryDataStaleError with what is stored (Q116 a).
func TestChangeRepositoryData_Stale(t *testing.T) {
	store := newRepoStore() // testSI at 3
	h := newShTestHandlers(store)
	ctx := context.Background()
	for _, c := range []struct {
		si       string
		expected int
		data     *string
		current  bool
	}{
		{testSI, 2, ptr("<x/>"), true},
		{testSI, -1, ptr("<x/>"), true},
		{testSI, 2, nil, true},
		{"GONE", 3, ptr("<x/>"), false},
		{"GONE", 3, nil, false},
	} {
		_, err := h.ChangeRepositoryData(ctx, testSubID, testMSISDN, c.si, c.expected, c.data)
		var stale *RepositoryDataStaleError
		if !errors.As(err, &stale) || (stale.Current != nil) != c.current ||
			(c.current && stale.Current.SequenceNumber != 3) {
			t.Fatalf("%+v: err %v", c, err)
		}
	}
	if store.rows[testSI].ServiceData != testServiceData {
		t.Fatal("stale change stored")
	}
	if _, err := h.ChangeRepositoryData(ctx, testSubID, testMSISDN, "GONE", -1, nil); !errors.Is(err, ErrRepositoryDataNotFound) {
		t.Fatalf("removing absent data: %v", err)
	}
}

// The content gets the checks of a PUR (Q93, Q94).
func TestChangeRepositoryData_Invalid(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	big := "<a>" + strings.Repeat("x", models.MaxShServiceData) + "</a>"
	for _, data := range []string{"", "text", "<a/><b/>", "<a>", "<p:a/>", "x<a/>", big} {
		_, err := h.ChangeRepositoryData(context.Background(), testSubID, testMSISDN, "NEW", -1, ptr(data))
		var invalid *RepositoryDataInvalidError
		if !errors.As(err, &invalid) {
			t.Fatalf("%.20q: err %v", data, err)
		}
	}
	if _, err := h.ChangeRepositoryData(context.Background(), testSubID, testMSISDN, "", -1, ptr("<a/>")); err == nil {
		t.Fatal("empty Service-Indication accepted")
	}
	if _, err := h.ChangeRepositoryData(context.Background(), testSubID, testMSISDN, "NEW", -1,
		ptr(`<p:a xmlns:p="urn:example"/>`)); err != nil {
		t.Fatalf("namespaced element: %v", err)
	}
}

// An Sh-Update in progress: repository.ErrUpdateInProgress (§6.1.2.1 step
// 5, the same store lock as a PUR).
func TestChangeRepositoryData_UpdateInProgress(t *testing.T) {
	store := newRepoStore()
	store.busy = true
	h := newShTestHandlers(store)
	if _, err := h.ChangeRepositoryData(context.Background(), testSubID, testMSISDN, testSI, 3, ptr("<x/>")); !errors.Is(err, repository.ErrUpdateInProgress) {
		t.Fatalf("err %v", err)
	}
}

// §6.1.4: every subscribed AS gets the Sh-Notif, the one that wrote the data
// too (no AS made this change). A removal carries the next sequence number
// without ServiceData, then the subscriptions go (§6.1.2.1 step 6).
func TestChangeRepositoryData_Notifies(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	for _, host := range []string{"as.test.net", "as2.test.net"} {
		requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), host)), diam.Success)
	}
	ctx := context.Background()
	if _, err := h.ChangeRepositoryData(ctx, testSubID, testMSISDN, testSI, 3, ptr("<new/>")); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 2 {
		t.Fatalf("Sh-Notifs %+v, want 2", *sent)
	}
	want := `<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>4</SequenceNumber><ServiceData><new/></ServiceData></RepositoryData>`
	if !strings.Contains((*sent)[0].userData, want) {
		t.Fatalf("User-Data %s", (*sent)[0].userData)
	}

	*sent = nil
	if row, err := h.ChangeRepositoryData(ctx, testSubID, testMSISDN, testSI, 4, nil); err != nil || row != nil {
		t.Fatalf("remove: %+v, %v", row, err)
	}
	want = `<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>5</SequenceNumber></RepositoryData>`
	if len(*sent) != 2 || !strings.Contains((*sent)[1].userData, want) {
		t.Fatalf("removal Sh-Notifs %+v", *sent)
	}
	if _, ok := store.rows[testSI]; ok || len(store.subs) != 0 {
		t.Fatalf("after removal: rows %v, subscriptions %+v", store.rows, store.subs)
	}
}

// Data removed with its IMS subscriber or by a restore (Q118 c): the removal
// Sh-Notif with the stored number plus one (Q116 a; 65535 -> 1), without
// ServiceData, to every subscribed AS, then the subscriptions go.
func TestNotifyRepositoryDataRemoved(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	for _, host := range []string{"as1.test.net", "as2.test.net"} {
		requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), host)), diam.Success)
	}
	h.NotifyRepositoryDataRemoved(context.Background(), testSubID, testSI, 65535, false)
	want := `<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>1</SequenceNumber></RepositoryData>`
	if len(*sent) != 2 || !strings.Contains((*sent)[0].userData, want) || !strings.Contains((*sent)[1].userData, want) {
		t.Fatalf("Sh-Notifs %+v", *sent)
	}
	if len(store.subs) != 0 {
		t.Fatalf("subscriptions left %+v", store.subs)
	}
}

// Data a restore kept but changed (Q119 a): the Sh-Notif carries the
// restored content and Sequence Number to every subscribed AS; the
// subscriptions stay.
func TestNotifyRepositoryDataRestored(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	for _, host := range []string{"as1.test.net", "as2.test.net"} {
		requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), host)), diam.Success)
	}
	h.NotifyRepositoryDataRestored(context.Background(), testSubID, testSI, 2, "<restored/>")
	want := `<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>2</SequenceNumber><ServiceData><restored/></ServiceData></RepositoryData>`
	if len(*sent) != 2 || !strings.Contains((*sent)[0].userData, want) || !strings.Contains((*sent)[1].userData, want) {
		t.Fatalf("Sh-Notifs %+v", *sent)
	}
	if len(store.subs) != 2 {
		t.Fatalf("subscriptions %+v, want both kept", store.subs)
	}
}

// The IMS subscriber is deleted (Q118 c, Q124 a): each removal Sh-Notif also
// names, in Sh-Data/Extension/Extension/DeletedIdentities, the identity the
// AS subscribed with (TS 29.328 §6.1.4.1, Annex C.1; ShDataType_Rel17.xsd
// tSh-Data-Extension2).
func TestNotifyRepositoryDataRemovedIdentitiesDeleted(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as1.test.net")), diam.Success)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testIMPUPlus, SubsReqTypeSubscribe, testSI), "as2.test.net")), diam.Success)
	h.NotifyRepositoryDataRemoved(context.Background(), testSubID, testSI, 3, true)
	if len(*sent) != 2 {
		t.Fatalf("Sh-Notifs %+v", *sent)
	}
	for _, p := range *sent {
		want := `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication>` +
			`<SequenceNumber>4</SequenceNumber></RepositoryData><Extension><Extension><DeletedIdentities><IMSPublicIdentity>` +
			p.publicIdentity + `</IMSPublicIdentity></DeletedIdentities></Extension></Extension></Sh-Data>`
		if p.userData != want {
			t.Fatalf("User-Data to %s:\n%s\nwant\n%s", p.destHost, p.userData, want)
		}
	}
	if len(store.subs) != 0 {
		t.Fatalf("subscriptions left %+v", store.subs)
	}
}
