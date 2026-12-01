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

// TS 29.272 §5.2.5.1.3 defines no removal of a PGW identity by NOR, and
// Service-Selection / Context-Identifier only accompany a PGW identity
// (Table 5.2.5.1.1/1). A NOR carrying them without MIP6-Agent-Info changes
// nothing, whichever access stored the identity.
func TestNOR_WithoutAgentInfoChangesNothing(t *testing.T) {
	fromMME := imsPGW()
	fromMME.Source = models.PGWIdentitySourceS6aNOR
	for name, avps := range map[string][]*diam.AVP{
		"Service-Selection only":  {serviceSelection("IMS")},
		"Context-Identifier only": {contextID(2)},
		"both":                    {serviceSelection("ims"), contextID(2)},
	} {
		t.Run(name, func(t *testing.T) {
			store := imsStore(fromMME, imsPGW()) // one from NOR, one from SWx
			store.pgw[1].APN = "internet"
			if rc := runNOR(t, store, norPGW(store.sub.IMSI, avps...)); rc != diam.Success {
				t.Fatalf("result = %d", rc)
			}
			if len(store.pgw) != 2 {
				t.Fatalf("identities = %+v, want both kept", store.pgw)
			}
		})
	}

	// Unknown IMSI without a PGW identity: nothing to look up, success.
	if rc := runNOR(t, imsStore(), norPGW("001019999999999", serviceSelection("ims"))); rc != diam.Success {
		t.Fatalf("unknown IMSI without MIP6-Agent-Info: result = %d, want 2001", rc)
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
	nor(serviceSelection("ims")) // no PGW identity: nothing changes
	expectPPR(t, calls, false)
	nor(otherPGWAgentInfo(), serviceSelection("ims")) // PGW changed
	expectPPR(t, calls, true)
}

func otherPGWAgentInfo() *diam.AVP {
	return avputil.NewMIP6AgentInfoAVP(avputil.MIP6AgentInfo{
		Host:  "topon.s5.pgw2.epc.mnc435.mcc311.3gppnetwork.org",
		Realm: "epc.mnc435.mcc311.3gppnetwork.org",
	})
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
	nor(serviceSelection("ims"))                 // no PGW identity

	if len(pub.put) != 1 || pub.put[0].IMSI != store.sub.IMSI || pub.put[0].Source != models.PGWIdentitySourceS6aNOR {
		t.Fatalf("put events = %+v", pub.put)
	}
	if len(pub.del) != 0 {
		t.Fatalf("NOR must never publish a removal: %v", pub.del)
	}
}
