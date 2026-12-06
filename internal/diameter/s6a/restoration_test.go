package s6a

import (
	"bytes"
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const restorationIMSI = "001010000000001"

func restorationULRStore() *s6aTestStore {
	return &s6aTestStore{
		sub: &models.Subscriber{IMSI: restorationIMSI, AUCID: 1, DefaultAPN: 1, APNList: "1", SubscribedRAUTAUTimer: 300},
		apn: &models.APN{APNID: 1, APN: "internet", QCI: 9, ARPPriority: 4, APNAMBRDown: 1000, APNAMBRUp: 1000, ChargingCharacteristics: "0800"},
	}
}

func ulrWithFeatureList2(t *testing.T, bits uint32) *diam.Message {
	t.Helper()
	req := buildSMSAwareULR(t, restorationIMSI, "", false)
	req.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(2)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(bits)),
	}})
	return decodeMessageForTest(t, req)
}

// TS 23.380 §5.4.2.3: support indicated in the ULR (S6a Feature-List-ID 2
// bit 16, TS 29.272 table 7.3.10/2) is stored per MME; a ULR without it
// stores false.
func TestULR_StoresPCSCFRestorationSupport(t *testing.T) {
	for _, tc := range []struct {
		bits uint32
		want bool
	}{
		{FeatureBitSMSInMME | FeatureBitPCSCFRestoration, true},
		{FeatureBitPCSCFRestoration, true},
		{FeatureBitSMSInMME, false}, // what vectorcore-mme 8c31da3 sends
	} {
		store := restorationULRStore()
		h := newS6aTestHandlers(store)
		if _, err := h.ULR(nil, ulrWithFeatureList2(t, tc.bits)); err != nil {
			t.Fatalf("ULR: %v", err)
		}
		u := store.lastMMEUpdate
		if u == nil || u.MMEPCSCFRestoration == nil || *u.MMEPCSCFRestoration != tc.want {
			t.Fatalf("bits %#x: MMEPCSCFRestoration = %v, want %v", tc.bits, u, tc.want)
		}
	}
}

// Bit 16 counts only in Feature-List-ID 2.
func TestULR_PCSCFRestorationBitInOtherListIgnored(t *testing.T) {
	req := buildSMSAwareULR(t, restorationIMSI, "", false)
	req.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(FeatureBitPCSCFRestoration)),
	}})
	if supportsPCSCFRestoration(decodeMessageForTest(t, req)) {
		t.Fatal("list 1 bit 16 taken as P-CSCF Restoration")
	}
}

func restorationSub(mme string, support *bool) *s6aTestStore {
	realm := "epc.mnc435.mcc311.3gppnetwork.org"
	s := &s6aTestStore{sub: &models.Subscriber{IMSI: restorationIMSI, MMEPCSCFRestoration: support}}
	if mme != "" {
		s.sub.ServingMME, s.sub.ServingMMERealm = &mme, &realm
	}
	return s
}

func TestPCSCFRestorationSupported(t *testing.T) {
	sgsn := "sgsn01"
	for name, tc := range map[string]struct {
		store *s6aTestStore
		want  bool
	}{
		"MME with support":    {restorationSub(idrTestMME, boolp(true)), true},
		"MME without support": {restorationSub(idrTestMME, boolp(false)), false},
		"MME support unknown": {restorationSub(idrTestMME, nil), false},
		"no serving MME":      {restorationSub("", boolp(true)), false},
		// An SGSN counts as not supporting it: the HSS keeps no feature
		// support for it.
		"SGSN only": {func() *s6aTestStore { s := restorationSub("", nil); s.sub.ServingSGSN = &sgsn; return s }(), false},
	} {
		got, err := newS6aTestHandlers(tc.store).PCSCFRestorationSupported(context.Background(), restorationIMSI)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, tc.want)
		}
	}
}

func sendRestorationIDR(t *testing.T, store *s6aTestStore) (*diam.Message, error) {
	t.Helper()
	conn := &idrCaptureConn{}
	h := newS6aTestHandlers(store)
	h.peers = &idrPeers{conn: conn}
	err := h.sendPCSCFRestorationIDR(context.Background(), restorationIMSI)
	if conn.Len() == 0 {
		return nil, err
	}
	loadIDRDict(t)
	m, derr := diam.ReadMessage(bytes.NewReader(conn.Bytes()), dict.Default)
	if derr != nil {
		t.Fatalf("decode IDR: %v", derr)
	}
	return m, err
}

// TS 29.272 §5.2.2.1.2 and §7.3.103: IDR-Flags "P-CSCF Restoration Request"
// (bit 8) and, sent only for that purpose, an empty Subscription-Data.
func TestPCSCFRestorationIDR(t *testing.T) {
	m, err := sendRestorationIDR(t, restorationSub(idrTestMME, boolp(true)))
	if err != nil || m == nil {
		t.Fatalf("IDR not sent: %v", err)
	}
	if m.Header.CommandCode != cmdIDR || m.Header.CommandFlags&diam.RequestFlag == 0 || m.Header.CommandFlags&diam.ProxiableFlag == 0 {
		t.Fatalf("header = %+v, want IDR request, PXY", m.Header)
	}
	if a, _ := m.FindAVP(avp.DestinationHost, 0); a == nil || string(a.Data.(datatype.DiameterIdentity)) != idrTestMME {
		t.Fatalf("Destination-Host = %v", a)
	}
	if a, _ := m.FindAVP(avp.UserName, 0); a == nil || string(a.Data.(datatype.UTF8String)) != restorationIMSI {
		t.Fatalf("User-Name = %v", a)
	}
	var flags, sd *diam.AVP
	for _, a := range m.AVP {
		switch {
		case a.Code == avpIDRFlags && a.VendorID == Vendor3GPP:
			flags = a
		case a.Code == avp.SubscriptionData && a.VendorID == Vendor3GPP:
			sd = a
		}
	}
	if flags == nil || uint32(flags.Data.(datatype.Unsigned32)) != IDRFlagPCSCFRestorationRequest {
		t.Fatalf("IDR-Flags = %v, want %#x", flags, IDRFlagPCSCFRestorationRequest)
	}
	if flags.Flags&(avp.Mbit|avp.Vbit) != avp.Mbit|avp.Vbit {
		t.Fatalf("IDR-Flags flags = %#x, want M and V (TS 29.272 table 7.3.1)", flags.Flags)
	}
	if sd == nil {
		t.Fatal("Subscription-Data missing")
	}
	if g, ok := sd.Data.(*diam.GroupedAVP); !ok || len(g.AVP) != 0 {
		t.Fatalf("Subscription-Data = %v, want empty", sd.Data)
	}
}

// TS 29.272 table 7.3.10/2 bit 16: without support in the ULR "the HSS shall
// not send subsequent IDR commands requesting the execution of HSS-based
// P-CSCF restoration procedures".
func TestPCSCFRestorationIDRNotSentWithoutSupport(t *testing.T) {
	for name, store := range map[string]*s6aTestStore{
		"no support":     restorationSub(idrTestMME, boolp(false)),
		"unknown":        restorationSub(idrTestMME, nil),
		"no serving MME": restorationSub("", boolp(true)),
		"not connected":  restorationSub("mme-elsewhere", boolp(true)),
	} {
		m, err := sendRestorationIDR(t, store)
		if m != nil || err == nil {
			t.Errorf("%s: IDR sent=%v err=%v", name, m != nil, err)
		}
	}
}
