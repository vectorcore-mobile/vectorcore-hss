package swx

import (
	"testing"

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

func TestSARRecordsServingAAA(t *testing.T) {
	loadTestDict(t)
	for name, sat := range map[string]int{
		"REGISTRATION":          sarRegistration,
		"AAA_USER_DATA_REQUEST": sarAAAUserDataRequest,
		// vectorcore-aaa never sends REGISTRATION, only PGW_UPDATE.
		"PGW_UPDATE": sarPGWUpdate,
	} {
		t.Run(name, func(t *testing.T) {
			store := newPGWStore()
			h := newPGWTestHandlers(store)
			runSAR(t, h, sarWithType(pgwTestIMSI, sat))
			if store.sub.ServingAAA == nil || *store.sub.ServingAAA != testAAA ||
				store.sub.ServingAAARealm == nil || *store.sub.ServingAAARealm != "example.net" ||
				store.sub.ServingAAATimestamp == nil {
				t.Fatalf("serving AAA = %v/%v", store.sub.ServingAAA, store.sub.ServingAAARealm)
			}
			// Same AAA again: no further write.
			runSAR(t, h, sarWithType(pgwTestIMSI, sat))
			if len(store.aaaUpdates) != 1 {
				t.Fatalf("updates = %d, want 1", len(store.aaaUpdates))
			}
			// Another AAA takes over.
			runSAR(t, h, withOriginHost(sarWithType(pgwTestIMSI, sat), "aaa2.example.net"))
			if *store.sub.ServingAAA != "aaa2.example.net" {
				t.Fatalf("serving AAA = %s, want aaa2", *store.sub.ServingAAA)
			}
		})
	}
}

func TestSARDeregistrationClearsOnlyOwnServingAAA(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	h := newPGWTestHandlers(store)
	runSAR(t, h, sarWithType(pgwTestIMSI, sarRegistration))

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
