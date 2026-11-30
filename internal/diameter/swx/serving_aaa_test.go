package swx

import (
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// newSARRequest uses Origin-Host aaa.example.net / Origin-Realm example.net.
const testAAA = "aaa.example.net"

func withOriginHost(msg *diam.Message, host string) *diam.Message {
	for _, a := range msg.AVP {
		if a.Code == avp.OriginHost {
			a.Data = datatype.DiameterIdentity(host)
		}
	}
	return msg
}

func runSAR(t *testing.T, h *Handlers, msg *diam.Message) {
	t.Helper()
	ans, err := h.SAR(nil, msg)
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	requireSuccess(t, ans)
}

// marFrom returns a MAR from host, optionally with AAA-Failure-Indication.
func marFrom(host string, aaaFailure bool) *diam.Message {
	msg := withOriginHost(newMARRequest(testSWxIMSI, schemeEAPAKA, ""), host)
	if aaaFailure {
		msg.NewAVP(avpAAAFailureIndication, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	}
	return msg
}

func TestMARStoresServingAAA(t *testing.T) {
	h, store := newMARHandlerWithStore(t, nil)

	// No AAA on record: the requester is stored (TS 29.273 §8.1.2.1.2 step 6).
	ans, err := h.MAR(nil, marFrom(testAAA, false))
	if err != nil {
		t.Fatalf("MAR: %v", err)
	}
	requireSuccess(t, ans)
	if store.sub.ServingAAA == nil || *store.sub.ServingAAA != testAAA ||
		store.sub.ServingAAARealm == nil || *store.sub.ServingAAARealm != "example.net" || store.sub.ServingAAATimestamp == nil {
		t.Fatalf("serving AAA = %v/%v", store.sub.ServingAAA, store.sub.ServingAAARealm)
	}

	// Same AAA again (re-authentication, case differs): no write.
	ans, _ = h.MAR(nil, marFrom("AAA.example.net", false))
	requireSuccess(t, ans)
	if len(store.aaaUpdates) != 1 {
		t.Fatalf("updates = %d, want 1", len(store.aaaUpdates))
	}
}

func TestMARRejectsOtherAAA(t *testing.T) {
	h, store := newMARHandlerWithStore(t, nil)
	store.sub.ServingAAA = strPtr(testAAA)

	ans, err := h.MAR(nil, overTheWire(t, marFrom("aaa2.example.net", false)))
	if err != nil {
		t.Fatalf("MAR: %v", err)
	}
	ans = overTheWire(t, ans)
	// TS 29.273 §8.1.2.1.2 step 5: IDENTITY_ALREADY_REGISTERED + the AAA on record.
	er := requireDirectAVP(t, ans, avp.ExperimentalResult, 0)
	if code := findGroupedChildAVP(er.Data.(*diam.GroupedAVP), avp.ExperimentalResultCode, 0); code == nil ||
		uint32(code.Data.(datatype.Unsigned32)) != DiameterErrorIdentityAlreadyRegistered {
		t.Fatalf("Experimental-Result = %v, want 5005", er.Data)
	}
	name := requireDirectAVP(t, ans, avp3GPPAAAServerName, Vendor3GPP)
	if string(name.Data.(datatype.DiameterIdentity)) != testAAA {
		t.Fatalf("3GPP-AAA-Server-Name = %v", name.Data)
	}
	if findAVPDirect(ans, avpSIPAuthDataItem, Vendor3GPP) != nil {
		t.Fatal("rejected MAR must not carry authentication vectors")
	}
	if *store.sub.ServingAAA != testAAA || len(store.aaaUpdates) != 0 {
		t.Fatal("rejected MAR changed the serving AAA")
	}
}

func TestMARAAAFailureIndicationTakesOver(t *testing.T) {
	const oldAAA = "aaa01.epc.mnc435.mcc311.3gppnetwork.org" // accepted by capturePeerLookup
	conn := &captureConn{}
	h, store := newMARHandlerWithStore(t, &capturePeerLookup{conn: conn})
	store.sub.ServingAAA = strPtr(oldAAA)
	store.sub.ServingAAARealm = strPtr("epc.mnc435.mcc311.3gppnetwork.org")

	ans, err := h.MAR(nil, overTheWire(t, marFrom("aaa2.example.net", true)))
	if err != nil {
		t.Fatalf("MAR: %v", err)
	}
	requireSuccess(t, ans)
	if *store.sub.ServingAAA != "aaa2.example.net" {
		t.Fatalf("serving AAA = %s, want aaa2.example.net", *store.sub.ServingAAA)
	}

	// The old AAA is told by RTR NEW_SERVER_ASSIGNED (sent asynchronously).
	deadline := time.Now().Add(time.Second)
	for conn.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	rtr := readCapturedMessage(t, conn)
	requireSWxHeader(t, rtr, cmdRTR)
	reason := requireDirectAVP(t, rtr, avpDeregistrationReason, Vendor3GPP)
	requireEnumeratedChild(t, reason.Data.(*diam.GroupedAVP), avpReasonCode, Vendor3GPP, RTRReasonNewServerAssigned)
}

func TestMARUnknownSubscriber(t *testing.T) {
	h, store := newMARHandlerWithStore(t, nil)
	store.sub = nil // AUC exists, subscriber does not
	ans, _ := h.MAR(nil, marFrom(testAAA, false))
	er := requireDirectAVP(t, ans, avp.ExperimentalResult, 0)
	if code := findGroupedChildAVP(er.Data.(*diam.GroupedAVP), avp.ExperimentalResultCode, 0); code == nil ||
		uint32(code.Data.(datatype.Unsigned32)) != DiameterErrorUserUnknown {
		t.Fatalf("Experimental-Result = %v, want 5001", er.Data)
	}
}

// SAR no longer records the AAA (that happens at MAR).
func TestSARDoesNotRecordServingAAA(t *testing.T) {
	loadTestDict(t)
	for _, sat := range []int{sarRegistration, sarAAAUserDataRequest, sarPGWUpdate} {
		store := newPGWStore()
		runSAR(t, newPGWTestHandlers(store), sarWithType(pgwTestIMSI, sat))
		if len(store.aaaUpdates) != 0 || store.sub.ServingAAA != nil {
			t.Fatalf("SAR %d recorded the serving AAA", sat)
		}
	}
}

func TestSARDeregistrationClearsOnlyOwnServingAAA(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	store.sub.ServingAAA = strPtr(testAAA)
	store.sub.ServingAAARealm = strPtr("example.net")
	h := newPGWTestHandlers(store)

	// A different (previous) AAA deregistering must not clear the current one.
	runSAR(t, h, withOriginHost(sarWithType(pgwTestIMSI, sarUserDeregistration), "old-aaa.example.net"))
	if store.sub.ServingAAA == nil || *store.sub.ServingAAA != testAAA {
		t.Fatalf("serving AAA cleared by another AAA: %v", store.sub.ServingAAA)
	}

	runSAR(t, h, sarWithType(pgwTestIMSI, sarUserDeregistration))
	if store.sub.ServingAAA != nil || store.sub.ServingAAARealm != nil {
		t.Fatalf("serving AAA not cleared: %v", store.sub.ServingAAA)
	}

	// Nothing on record: deregistration does not write.
	n := len(store.aaaUpdates)
	runSAR(t, h, sarWithType(pgwTestIMSI, sarAdministrativeDeregistration))
	if len(store.aaaUpdates) != n {
		t.Fatal("deregistration wrote with no AAA on record")
	}
}

func TestSendPPRForIMSIUsesServingAAA(t *testing.T) {
	loadTestDict(t)
	const aaa = "aaa01.epc.mnc435.mcc311.3gppnetwork.org" // accepted by capturePeerLookup

	store := imsInternetStore(lteIMSPGW())
	store.sub.ServingAAA = strPtr(aaa)
	store.sub.ServingAAARealm = strPtr("epc.mnc435.mcc311.3gppnetwork.org")
	conn := &captureConn{}
	newSendTestHandler(&capturePeerLookup{conn: conn}, store).SendPPRForIMSI(pgwTestIMSI)

	msg := readCapturedMessage(t, conn)
	requireSWxHeader(t, msg, cmdPPR)
	if dh := requireDirectAVP(t, msg, avp.DestinationHost, 0); string(dh.Data.(datatype.DiameterIdentity)) != aaa {
		t.Fatalf("Destination-Host = %v", dh.Data)
	}
	ud := requireDirectAVP(t, msg, avpNon3GPPUserData, Vendor3GPP)
	var imsCfg []*diam.AVP
	for _, a := range ud.Data.(*diam.GroupedAVP).AVP {
		if a.Code != avp.APNConfiguration {
			continue
		}
		children := groupChildren(t, a)
		for _, c := range children {
			if c.Code == avp.ServiceSelection && string(c.Data.Serialize()) == "IMS" {
				imsCfg = children
			}
		}
	}
	if info, ok := agentInfo(imsCfg); !ok || info.Host != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("PPR IMS MIP6-Agent-Info = %+v ok=%v", info, ok)
	}
}

func TestSendPPRForIMSISkippedWithoutServingAAA(t *testing.T) {
	loadTestDict(t)
	conn := &captureConn{}
	h := newSendTestHandler(&capturePeerLookup{conn: conn}, imsInternetStore(lteIMSPGW()))
	h.SendPPRForIMSI(pgwTestIMSI)
	h.SendPPRForIMSI("001019999999999") // unknown IMSI
	if conn.Len() != 0 {
		t.Fatal("PPR sent without a serving AAA")
	}
}
