package swx

import (
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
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

// resultOf returns the Experimental-Result-Code, or the Result-Code.
func resultOf(t *testing.T, ans *diam.Message) uint32 {
	t.Helper()
	if rc := findAVPDirect(ans, avp.ResultCode, 0); rc != nil {
		return uint32(rc.Data.(datatype.Unsigned32))
	}
	er := requireDirectAVP(t, ans, avp.ExperimentalResult, 0)
	code := findGroupedChildAVP(er.Data.(*diam.GroupedAVP), avp.ExperimentalResultCode, 0)
	if code == nil {
		t.Fatal("Experimental-Result without code")
	}
	return uint32(code.Data.(datatype.Unsigned32))
}

func sarResult(t *testing.T, h *Handlers, msg *diam.Message) (uint32, *diam.Message) {
	t.Helper()
	ans, err := h.SAR(nil, overTheWire(t, msg))
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	ans = overTheWire(t, ans)
	return resultOf(t, ans), ans
}

// SAR does not record the AAA (that happens at MAR).
func TestSARDoesNotRecordServingAAA(t *testing.T) {
	loadTestDict(t)
	for _, sat := range []int{sarRegistration, sarAAAUserDataRequest, sarPGWUpdate} {
		store := newPGWStore()
		runSAR(t, newPGWTestHandlers(store), sarWithType(pgwTestIMSI, sat, serviceSelectionAVP("ims")))
		if len(store.aaaUpdates) != 0 {
			t.Fatalf("SAR %d wrote the serving AAA", sat)
		}
	}
}

// TS 29.273 §8.1.2.2.2.2 step 2: a SAR from another AAA is rejected with
// IDENTITY_ALREADY_REGISTERED and the AAA on record, for every type.
func TestSARFromOtherAAARejected(t *testing.T) {
	loadTestDict(t)
	for _, sat := range []int{sarRegistration, sarAAAUserDataRequest, sarPGWUpdate, sarUserDeregistration, sarAdministrativeDeregistration} {
		store := newPGWStore()
		code, ans := sarResult(t, newPGWTestHandlers(store),
			withOriginHost(sarWithType(pgwTestIMSI, sat, serviceSelectionAVP("ims"), mip6AgentInfoAVP("pgw1.epc", "epc")), "aaa2.example.net"))
		if code != DiameterErrorIdentityAlreadyRegistered {
			t.Fatalf("SAR %d result = %d, want 5005", sat, code)
		}
		if name := findAVPDirect(ans, avp3GPPAAAServerName, Vendor3GPP); name == nil ||
			string(name.Data.(datatype.DiameterIdentity)) != testAAA {
			t.Fatalf("SAR %d 3GPP-AAA-Server-Name = %v", sat, name)
		}
		if findAVPDirect(ans, avpNon3GPPUserData, Vendor3GPP) != nil || len(store.upserts) != 0 ||
			len(store.aaaUpdates) != 0 || *store.sub.ServingAAA != testAAA {
			t.Fatalf("SAR %d from another AAA had an effect", sat)
		}
	}
}

// No AAA on record: UNABLE_TO_COMPLY (Result-Code); PGW_UPDATE gets
// IDENTITY_NOT_REGISTERED.
func TestSARWithoutRegisteredAAA(t *testing.T) {
	loadTestDict(t)
	for sat, want := range map[int]uint32{
		sarRegistration:       diam.UnableToComply,
		sarAAAUserDataRequest: diam.UnableToComply,
		sarUserDeregistration: diam.UnableToComply,
		sarPGWUpdate:          DiameterErrorIdentityNotRegistered,
	} {
		store := newPGWStore()
		store.sub.ServingAAA, store.sub.ServingAAARealm = nil, nil
		code, ans := sarResult(t, newPGWTestHandlers(store),
			sarWithType(pgwTestIMSI, sat, serviceSelectionAVP("ims"), mip6AgentInfoAVP("pgw1.epc", "epc")))
		if code != want {
			t.Fatalf("SAR %d result = %d, want %d", sat, code, want)
		}
		if want == diam.UnableToComply && findAVPDirect(ans, avp.ResultCode, 0) == nil {
			t.Fatalf("SAR %d: UNABLE_TO_COMPLY must be a Result-Code", sat)
		}
		if len(store.upserts) != 0 {
			t.Fatalf("SAR %d stored a PGW identity without a registered AAA", sat)
		}
	}
}

// Same AAA but no APN configuration: NO_NON_3GPP_SUBSCRIPTION and the AAA
// name is removed.
func TestSARNoAPNConfiguration(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	store.apns = map[int]*models.APN{} // subscribed APN ids resolve to nothing
	code, _ := sarResult(t, newPGWTestHandlers(store), sarWithType(pgwTestIMSI, sarRegistration))
	if code != DiameterErrorUserNoNon3GPPSubscription {
		t.Fatalf("result = %d, want 5450", code)
	}
	if store.sub.ServingAAA != nil {
		t.Fatal("AAA name not removed")
	}
}

func TestSARDeregistrationClearsServingAAA(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	h := newPGWTestHandlers(store)

	runSAR(t, h, sarWithType(pgwTestIMSI, sarUserDeregistration))
	if store.sub.ServingAAA != nil || store.sub.ServingAAARealm != nil {
		t.Fatalf("serving AAA not cleared: %v", store.sub.ServingAAA)
	}
	if u := store.aaaUpdates[len(store.aaaUpdates)-1]; u.Timestamp == nil {
		t.Fatal("serving AAA cleared without the time")
	}
	// A second deregistration finds no AAA on record: UNABLE_TO_COMPLY, no write.
	n := len(store.aaaUpdates)
	if code, _ := sarResult(t, h, sarWithType(pgwTestIMSI, sarAdministrativeDeregistration)); code != diam.UnableToComply {
		t.Fatalf("result = %d, want 5012", code)
	}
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
