package s6a

import (
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func str(p *string) string {
	if p == nil {
		return "-"
	}
	return *p
}

// TS 29.272 §5.2.1.3.3: the location in the PUR of the serving MME is stored
// and replicated. The octets are worked out by hand from TS 29.274 §8.21.4 and
// §8.21.5 for MCC 001, MNC 01, TAC 0x1234 and ECI 0xABCDEF1.
func TestPURStoresLocation(t *testing.T) {
	const imsi = "001010000000001"
	tai := []byte{0x00, 0xF1, 0x10, 0x12, 0x34}
	ecgi := []byte{0x00, 0xF1, 0x10, 0x0A, 0xBC, 0xDE, 0xF1}
	va := func(code uint32, d datatype.Type) *diam.AVP { return diam.NewAVP(code, avp.Vbit, Vendor3GPP, d) }
	cell := va(1602, datatype.OctetString(ecgi))
	area := va(1603, datatype.OctetString(tai))
	age := func(n uint32) *diam.AVP { return va(1611, datatype.Unsigned32(n)) }

	for _, tc := range []struct {
		name   string
		origin string
		loc    []*diam.AVP
		want   [6]string // MCC, MNC, TAC, eNodeB, cell, ECI
		age    time.Duration
	}{
		{"cell and area", "mme1.test.net", []*diam.AVP{cell, area, age(5)}, [6]string{"001", "01", "4660", "703710", "241", "180150001"}, 5 * time.Minute},
		{"unknown AVP in it", "mme1.test.net", []*diam.AVP{va(1609, datatype.OctetString("x")), cell}, [6]string{"001", "01", "-", "703710", "241", "180150001"}, 0},
		{"area only", "mme1.test.net", []*diam.AVP{area}, [6]string{"001", "01", "4660", "-", "-", "-"}, 0},
		{"age over the maximum", "mme1.test.net", []*diam.AVP{area, age(0xFFFFFFFF)}, [6]string{"001", "01", "4660", "-", "-", "-"}, 32767 * time.Minute},
		{"age only", "mme1.test.net", []*diam.AVP{age(5)}, [6]string{}, 0},
		{"wrong length", "mme1.test.net", []*diam.AVP{va(1602, datatype.OctetString("abc"))}, [6]string{}, 0},
		{"MCC not decimal", "mme1.test.net", []*diam.AVP{va(1603, datatype.OctetString([]byte{0xFF, 0xFF, 0xFF, 0, 1}))}, [6]string{}, 0},
		{"none", "mme1.test.net", nil, [6]string{}, 0},
		{"not the serving MME", "mme0.test.net", []*diam.AVP{cell, area}, [6]string{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &s6aTestStore{sub: &models.Subscriber{IMSI: imsi, ServingMME: strPtr("mme1.test.net")}}
			pub := &mmeRecPub{}
			h := newS6aTestHandlers(store)
			h.WithGeored(pub)
			req := diam.NewRequest(diam.PurgeUE, AppIDS6a, nil)
			req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("test-session"))
			req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(tc.origin))
			req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
			req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
			req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
			if tc.loc != nil {
				req.NewAVP(1496, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{va(1600, &diam.GroupedAVP{AVP: tc.loc})}})
			}
			ans, err := h.PUR(nil, decodeMessageForTest(t, req))
			if err != nil {
				t.Fatal(err)
			}
			if rc, err := ans.FindAVP(avp.ResultCode, 0); err != nil || rc.Data != datatype.Unsigned32(diam.Success) {
				t.Fatalf("Result-Code = %v (%v)", rc, err)
			}
			u := store.lastMMEUpdate
			if tc.origin != "mme1.test.net" {
				if u != nil {
					t.Fatalf("stored %+v", u)
				}
				return
			}
			if u == nil || u.ClearLocation || len(pub.mme) != 1 {
				t.Fatalf("stored %+v, published %+v", u, pub.mme)
			}
			p := pub.mme[0]
			if tc.want[0] == "" {
				if u.MCC != nil || u.LocationTimestamp != nil || p.MCC != nil {
					t.Fatalf("stored %+v, published %+v, want no location", u, p)
				}
				return
			}
			if got := [6]string{str(u.MCC), str(u.MNC), str(u.TAC), str(u.ENodeBID), str(u.CellID), str(u.ECI)}; got != tc.want {
				t.Fatalf("stored %q, want %q", got, tc.want)
			}
			if got := [6]string{str(p.MCC), str(p.MNC), str(p.TAC), str(p.ENodeBID), str(p.CellID), str(p.ECI)}; got != tc.want {
				t.Fatalf("published %q, want %q", got, tc.want)
			}
			if got := u.Timestamp.Sub(*u.LocationTimestamp); got != tc.age || !p.LocationTimestamp.Equal(*u.LocationTimestamp) {
				t.Fatalf("age %v, want %v", got, tc.age)
			}
		})
	}
}

// TS 29.272 §5.2.1.1.3: the ULR of a purged UE deletes the stored location,
// unless it brings a new one. That of another UE without a location keeps it.
func TestULRDeletesLocationOfPurgedUE(t *testing.T) {
	const imsi = "001010000000001"
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	uli := []byte{0x08, 0x00, 0xF1, 0x10, 0x12, 0x34}
	for _, tc := range []struct {
		name  string
		mme   *string
		since *time.Time
		uli   []byte
		clear bool
	}{
		{"purged", nil, &at, nil, true},
		{"purged, new location", nil, &at, uli, false},
		{"registered", strPtr("mme.test.net"), &at, nil, false},
		{"never registered", nil, nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &s6aTestStore{
				sub: &models.Subscriber{IMSI: imsi, DefaultAPN: 1, APNList: "1", ServingMME: tc.mme, ServingMMETimestamp: tc.since},
				apn: &models.APN{APNID: 1, APN: "internet"},
			}
			pub := &mmeRecPub{}
			h := newS6aTestHandlers(store)
			h.WithGeored(pub)
			req := buildSMSAwareULR(t, imsi, "", false)
			if tc.uli != nil {
				// User-Location-Info
				req.NewAVP(22, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(tc.uli))
			}
			if _, err := h.ULR(nil, decodeMessageForTest(t, req)); err != nil {
				t.Fatal(err)
			}
			u := store.lastMMEUpdate
			if u == nil || u.ClearLocation != tc.clear || (u.MCC != nil) != (tc.uli != nil) {
				t.Fatalf("stored %+v", u)
			}
			if len(pub.mme) != 1 || pub.mme[0].LocationCleared != tc.clear {
				t.Fatalf("published %+v", pub.mme)
			}
		})
	}
}
