package s6a

import (
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// norPGW builds a NOR as an MME sends it after selecting a PGW: IETF AVPs
// (MIP6-Agent-Info, Service-Selection) with vendor 0, no V-bit.
func norPGW(imsi string, avps ...*diam.AVP) *diam.Message {
	req := diam.NewRequest(diam.Notify, AppIDS6a, nil)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("nor-pgw"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.test.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	for _, a := range avps {
		req.AddAVP(a)
	}
	return req
}

func serviceSelection(apn string) *diam.AVP {
	return diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(apn))
}

func contextID(id uint32) *diam.AVP {
	return diam.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(id))
}

func pgwAgentInfo() *diam.AVP {
	return avputil.NewMIP6AgentInfoAVP(avputil.MIP6AgentInfo{
		Host:  "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org",
		Realm: "epc.mnc435.mcc311.3gppnetwork.org",
		IPv4:  net.ParseIP("10.90.250.10"),
	})
}

// runNOR sends req over the wire (serialize + decode with the loaded
// dictionaries) and returns the answer's Result-Code / Experimental-Result-Code.
func runNOR(t *testing.T, store *s6aTestStore, req *diam.Message) uint32 {
	t.Helper()
	ans, _ := newS6aTestHandlers(store).NOR(nil, decodeMessageForTest(t, req))
	if rc, err := ans.FindAVP(avp.ResultCode, 0); err == nil && rc != nil {
		return uint32(rc.Data.(datatype.Unsigned32))
	}
	er, err := ans.FindAVP(avp.ExperimentalResult, 0)
	if err != nil || er == nil {
		t.Fatal("answer has neither Result-Code nor Experimental-Result")
	}
	for _, c := range er.Data.(*diam.GroupedAVP).AVP {
		if c.Code == avp.ExperimentalResultCode {
			return uint32(c.Data.(datatype.Unsigned32))
		}
	}
	t.Fatal("Experimental-Result without code")
	return 0
}

func TestNOR_StoresPGWIdentityByServiceSelection(t *testing.T) {
	store := imsStore()
	rc := runNOR(t, store, norPGW(store.sub.IMSI, pgwAgentInfo(), serviceSelection("ims.mnc435.mcc311.gprs"), contextID(2),
		diam.NewAVP(avp.VisitedNetworkIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("mnc001.mcc001.3gppnetwork.org"))))
	if rc != diam.Success {
		t.Fatalf("result = %d, want 2001", rc)
	}
	if len(store.pgw) != 1 {
		t.Fatalf("stored %d identities, want 1", len(store.pgw))
	}
	got := store.pgw[0]
	if got.SubscriberID != 42 || got.APN != "ims" || got.Source != models.PGWIdentitySourceS6aNOR ||
		*got.MIPHomeAgentHost != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" ||
		*got.MIPHomeAgentRealm != "epc.mnc435.mcc311.3gppnetwork.org" || *got.MIPHomeAgentIPv4 != "10.90.250.10" ||
		got.ContextIdentifier == nil || *got.ContextIdentifier != 2 ||
		got.VisitedNetworkID == nil || *got.VisitedNetworkID != "mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("stored %+v", got)
	}

	// The next ULA hands it back for the IMS APN.
	if _, ok := pgwOf(t, apnConfigs(t, runULA(t, store))["IMS"]); !ok {
		t.Fatal("stored NOR identity not returned in ULA")
	}
}

func TestNOR_StoresPGWIdentityByContextIdentifier(t *testing.T) {
	store := imsStore() // ULA order: internet (1), IMS (2)
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, pgwAgentInfo(), contextID(2))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 1 || store.pgw[0].APN != "ims" {
		t.Fatalf("stored %+v, want one identity for ims", store.pgw)
	}
}

func TestNOR_UnknownContextIdentifierIgnored(t *testing.T) {
	store := imsStore()
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, pgwAgentInfo(), contextID(9))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 0 {
		t.Fatalf("stored %+v", store.pgw)
	}
}

func TestNOR_RemovalDeletesOwnIdentityOnly(t *testing.T) {
	fromMME := imsPGW()
	fromMME.Source = models.PGWIdentitySourceS6aNOR
	internet := imsPGW()
	internet.APN = "internet"
	internet.Source = models.PGWIdentitySourceS6aNOR

	// PDN connection released on LTE: MME-reported identity is removed,
	// other APNs are untouched.
	store := imsStore(fromMME, internet)
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, serviceSelection("IMS"))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 1 || store.pgw[0].APN != "internet" {
		t.Fatalf("after removal: %+v, want only internet", store.pgw)
	}

	// Removal by Context-Identifier alone.
	store = imsStore(fromMME)
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, contextID(2))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 0 {
		t.Fatalf("after removal by Context-Identifier: %+v", store.pgw)
	}

	// The PDN connection moved to Wi-Fi (SWx PGW_UPDATE): a late removal
	// from the MME must not wipe it.
	store = imsStore(imsPGW()) // source swx_pgw_update
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, serviceSelection("ims"))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 1 || store.pgw[0].Source != models.PGWIdentitySourceSWxPGWUpdate {
		t.Fatalf("SWx identity removed by NOR: %+v", store.pgw)
	}

	// Nothing stored: removal is a no-op success.
	store = imsStore()
	if rc := runNOR(t, store, norPGW(store.sub.IMSI, serviceSelection("ims"))); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
}

func TestNOR_PGWIdentityUnknownIMSI(t *testing.T) {
	store := imsStore()
	rc := runNOR(t, store, norPGW("001019999999999", pgwAgentInfo(), serviceSelection("ims")))
	if rc != avputil.DiameterErrorUserUnknown {
		t.Fatalf("result = %d, want %d", rc, avputil.DiameterErrorUserUnknown)
	}
	if len(store.pgw) != 0 {
		t.Fatal("stored identity for unknown IMSI")
	}
}

// Alert-only NOR (no PGW AVPs) keeps its current behaviour: success, no
// subscriber lookup needed, nothing stored or removed.
func TestNOR_AlertOnlyLeavesPGWIdentityAlone(t *testing.T) {
	store := &s6aTestStore{pgw: []models.PGWIdentity{imsPGW()}}
	if rc := runNOR(t, store, buildNORForTest(t, "001010000000010", AlertReasonUEPresent)); rc != diam.Success {
		t.Fatalf("result = %d", rc)
	}
	if len(store.pgw) != 1 {
		t.Fatal("alert-only NOR touched PGW identities")
	}
}

// expectPPR waits briefly for the PGW-changed callback (it runs in a
// goroutine) and reports whether it fired.
func expectPPR(t *testing.T, calls chan string, want bool) {
	t.Helper()
	select {
	case imsi := <-calls:
		if !want {
			t.Fatalf("unexpected PPR trigger for %s", imsi)
		}
	case <-time.After(200 * time.Millisecond):
		if want {
			t.Fatal("no PPR trigger")
		}
	}
}

func TestNOR_TriggersPPROnlyOnChange(t *testing.T) {
	store := imsStore()
	calls := make(chan string, 10)
	h := newS6aTestHandlers(store).WithOnPGWIdentityChanged(func(imsi string) { calls <- imsi })
	nor := func(avps ...*diam.AVP) {
		t.Helper()
		if _, err := h.NOR(nil, decodeMessageForTest(t, norPGW(store.sub.IMSI, avps...))); err != nil {
			t.Fatalf("NOR: %v", err)
		}
	}

	nor(pgwAgentInfo(), serviceSelection("ims")) // new
	expectPPR(t, calls, true)
	nor(pgwAgentInfo(), serviceSelection("ims")) // same PGW again
	expectPPR(t, calls, false)
	nor(serviceSelection("ims")) // removed
	expectPPR(t, calls, true)
	nor(serviceSelection("ims")) // nothing left to remove
	expectPPR(t, calls, false)

	// Identity from SWx is kept on NOR removal: nothing changed, no PPR.
	store.pgw = []models.PGWIdentity{imsPGW()}
	nor(serviceSelection("ims"))
	expectPPR(t, calls, false)
}

type norRecPub struct {
	geored.NoopTypedPublisher
	put []geored.PayloadPGWIdentity
	del []string
}

func (r *norRecPub) PublishPGWIdentityPut(p geored.PayloadPGWIdentity) { r.put = append(r.put, p) }
func (r *norRecPub) PublishPGWIdentityDel(imsi, apn string)            { r.del = append(r.del, imsi+"/"+apn) }

func TestNOR_PublishesGeored(t *testing.T) {
	store := imsStore()
	pub := &norRecPub{}
	h := newS6aTestHandlers(store)
	h.WithGeored(pub)
	nor := func(avps ...*diam.AVP) {
		t.Helper()
		if _, err := h.NOR(nil, decodeMessageForTest(t, norPGW(store.sub.IMSI, avps...))); err != nil {
			t.Fatalf("NOR: %v", err)
		}
	}

	nor(pgwAgentInfo(), serviceSelection("ims"))
	nor(pgwAgentInfo(), serviceSelection("ims")) // unchanged
	nor(serviceSelection("ims"))                 // removed
	nor(serviceSelection("ims"))                 // nothing to remove

	if len(pub.put) != 1 || pub.put[0].IMSI != store.sub.IMSI || pub.put[0].Source != models.PGWIdentitySourceS6aNOR {
		t.Fatalf("put events = %+v", pub.put)
	}
	if len(pub.del) != 1 || pub.del[0] != store.sub.IMSI+"/ims" {
		t.Fatalf("del events = %v", pub.del)
	}
}
