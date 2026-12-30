package cx

import (
	"context"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// marStore is a sarStore with the AUC data a MAR needs.
type marStore struct {
	sarStore
	auc *models.AUC
}

func (s *marStore) GetAUCByIMSI(_ context.Context, imsi string) (*models.AUC, error) {
	if s.auc != nil && s.auc.IMSI != nil && *s.auc.IMSI == imsi {
		return s.auc, nil
	}
	return nil, repository.ErrNotFound
}

func (s *marStore) AtomicGetAndIncrementSQN(_ context.Context, _ int, delta int64) (*models.AUC, error) {
	s.auc.SQN += delta
	updated := *s.auc // as the real store
	return &updated, nil
}

const (
	scscfBPeer = "scscf-b.example.net"
	// TS 35.208 test set 1 (not a real subscriber).
	testKi  = "465b5ce8b199b49faa5f0a2ee238a6bc"
	testOPc = "cd63cb71954a9f4e48a5994e37a02baf"
)

// newMARTest returns handlers whose subscriber is sub (with an AUC), and the
// connection of the S-CSCF at scscfPeer (the "old" S-CSCF A), which answers
// RTRs with DIAMETER_SUCCESS. Background work runs inline.
func newMARTest(t *testing.T, sub *models.IMSSubscriber) (*Handlers, *marStore, *fakeConn, *scscfPublisher) {
	t.Helper()
	loadCxTestDict(t)
	imsi := *sub.IMSI
	store := &marStore{sarStore: sarStore{cxStore: cxStore{sub: sub}},
		auc: &models.AUC{AUCID: 1, Ki: testKi, OPc: testOPc, AMF: "8000", IMSI: &imsi}}
	pub := &scscfPublisher{}
	h := newCxTestHandlers(store).WithGeored(pub)
	h.mcc, h.mnc = "311", "435"
	conn := &fakeConn{answer: answerWith(diam.Success, 0), h: h}
	h.peers = fakePeers{scscfPeer: conn}
	h.async = func(f func()) { f() }
	return h, store, conn, pub
}

// newMARRequest is a MAR from the S-CSCF serverName at originHost
// (TS 29.229 §6.1.7). auts adds SIP-Authorization (RAND||AUTS), the
// synchronisation failure case.
func newMARRequest(serverName, originHost string, auts bool) *diam.Message {
	req := diam.NewRequest(303, AppIDCx, dict.Default)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("scscf;mar;1"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(originHost))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(privateID))
	req.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("sip:+16752012832@ims.mnc435.mcc311.3gppnetwork.org"))
	item := []*diam.AVP{diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("Digest-AKAv1-MD5"))}
	if auts {
		item = append(item, diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(make([]byte, 30))))
	}
	req.NewAVP(avpSIPAuthDataItem, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: item})
	req.NewAVP(avpSIPNumberAuthItems, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
	req.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(serverName))
	return req
}

func runMAR(t *testing.T, h *Handlers, req *diam.Message) {
	t.Helper()
	ans, err := h.MAR(nil, req)
	if err != nil {
		t.Fatalf("MAR failed: %v", err)
	}
	requireResultCodeSuccess(t, ans)
	if findCxAVP(ans, avpSIPAuthDataItem, Vendor3GPP) == nil {
		t.Fatal("MAA has no SIP-Auth-Data-Item")
	}
}

func requireAuthPending(t *testing.T, sub *models.IMSSubscriber, want bool) {
	t.Helper()
	if authPending(sub) != want {
		t.Fatalf("authentication pending flag = %v, want %v", authPending(sub), want)
	}
}

func sentRTRs(c *fakeConn) []*diam.Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*diam.Message
	for _, m := range c.sent {
		if m.Header.CommandCode == cmdRTR {
			out = append(out, m)
		}
	}
	return out
}

// TS 29.228 §6.3.1 step 5, Not Registered, no S-CSCF name stored: "the HSS
// shall store the S-CSCF name ... [and] set the ... authentication pending
// flag". The registration state is unchanged; UAR then answers
// DIAMETER_SUBSEQUENT_REGISTRATION with the name (§6.1.1.1 step 6).
func TestMARStoresSCSCFNameForNotRegisteredUser(t *testing.T) {
	sub := &models.IMSSubscriber{MSISDN: "16752012832", IMSI: strp("311435000070570")}
	h, store, conn, pub := newMARTest(t, sub)

	runMAR(t, h, newMARRequest(scscfB, scscfBPeer, false))

	requireState(t, &store.sarStore, scscfB, models.IMSRegStateNotRegistered)
	requireAuthPending(t, store.sub, true)
	if host, realm, priv, err := assignmentTarget(store.sub); err != nil || host != scscfBPeer || realm != "example.net" || priv != privateID {
		t.Fatalf("stored address %q %q %q (%v), want the MAR's Origin-Host/Realm and User-Name", host, realm, priv, err)
	}
	if len(pub.got) != 1 || pub.got[0].AuthPending == nil || !*pub.got[0].AuthPending ||
		pub.got[0].RegState == nil || *pub.got[0].RegState != models.IMSRegStateNotRegistered {
		t.Fatalf("GeoRed payload = %+v, want the flag set and the state Not Registered", pub.got)
	}
	if n := len(sentRTRs(conn)); n != 0 {
		t.Fatalf("%d RTRs sent for a user that was not registered", n)
	}

	uaa, err := h.UAR(nil, newUARRequest(privateID, "sip:+16752012832@ims.mnc435.mcc311.3gppnetwork.org"))
	if err != nil {
		t.Fatalf("UAR failed: %v", err)
	}
	if a := findCxAVP(uaa, avpServerName, Vendor3GPP); a == nil || string(a.Data.(datatype.UTF8String)) != scscfB {
		t.Fatalf("UAA Server-Name = %v, want %s", a, scscfB)
	}
	requireExperimentalResult(t, uaa, DiameterSubsequentRegistration)
}

// TS 29.228 §6.3.1 step 5, Registered, name different: overwrite it and set
// the flag; §8.1.1: RTR NEW_SERVER_ASSIGNED to the old S-CSCF, listing every
// public identity. The new S-CSCF's SAR REGISTRATION then succeeds (§8.1.2
// does not refuse it) and clears the flag (§6.1.2.1).
func TestMARFromNewSCSCFOverwritesAndCancelsOldSCSCF(t *testing.T) {
	sub := assignedSubscriber()
	sub.IFCProfileID = intp(7)
	h, store, conn, _ := newMARTest(t, sub)
	store.ifc = &models.IFCProfile{IFCProfileID: 7, XMLData: testIFC.XMLData}

	runMAR(t, h, newMARRequest(scscfB, scscfBPeer, false))

	requireState(t, &store.sarStore, scscfB, models.IMSRegStateRegistered)
	requireAuthPending(t, store.sub, true)
	rtrs := sentRTRs(conn)
	if len(rtrs) != 1 {
		t.Fatalf("%d RTRs sent to the old S-CSCF, want 1", len(rtrs))
	}
	rtr := rtrs[0]
	if got := avpString(t, rtr, avp.DestinationHost, 0); got != scscfPeer {
		t.Fatalf("RTR Destination-Host = %q, want the old S-CSCF %q", got, scscfPeer)
	}
	if got := avpString(t, rtr, avp.UserName, 0); got != privateID {
		t.Fatalf("RTR User-Name = %q, want %q", got, privateID)
	}
	reason, err := rtr.FindAVP(avpReasonCode, Vendor3GPP)
	if err != nil || int(reason.Data.(datatype.Enumerated)) != RTRReasonNewServerAssigned {
		t.Fatalf("RTR Reason-Code = %v (%v), want NEW_SERVER_ASSIGNED", reason, err)
	}
	var publics []string
	for _, a := range rtr.AVP {
		if a.Code == avpPublicIdentity && a.VendorID == Vendor3GPP {
			publics = append(publics, string(a.Data.(datatype.UTF8String)))
		}
	}
	if len(publics) != 2 || !strings.HasPrefix(publics[0], "sip:16752012832@") || publics[1] != "tel:16752012832" {
		t.Fatalf("RTR Public-Identity = %v, want the subscriber's SIP and tel URIs", publics)
	}

	req := newSARRequest(scscfB, SATRegistration)
	saa, err := h.SAR(nil, req)
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	requireResultCodeSuccess(t, saa)
	requireState(t, &store.sarStore, scscfB, models.IMSRegStateRegistered)
	requireAuthPending(t, store.sub, false)
}

// TS 29.228 §8.1.1: "If the Diameter client addresses match, the
// deregistration shall not be initiated." The name is still overwritten.
func TestMARNewNameSameDiameterClientSendsNoRTR(t *testing.T) {
	h, store, conn, _ := newMARTest(t, assignedSubscriber())

	runMAR(t, h, newMARRequest(scscfB, scscfPeer, false))

	requireState(t, &store.sarStore, scscfB, models.IMSRegStateRegistered)
	if n := len(sentRTRs(conn)); n != 0 {
		t.Fatalf("%d RTRs sent, want none: same Diameter client", n)
	}
}

// TS 29.228 §6.3.1 step 5, Registered, name identical: authentication data
// only; nothing is stored and no RTR is sent.
func TestMARFromAssignedSCSCFChangesNothing(t *testing.T) {
	h, store, conn, pub := newMARTest(t, assignedSubscriber())

	runMAR(t, h, newMARRequest(scscfA, scscfPeer, false))

	requireState(t, &store.sarStore, scscfA, models.IMSRegStateRegistered)
	requireAuthPending(t, store.sub, false)
	if store.updates != 0 || len(pub.got) != 0 || len(sentRTRs(conn)) != 0 {
		t.Fatalf("updates %d, GeoRed %d, RTRs %d: want none", store.updates, len(pub.got), len(sentRTRs(conn)))
	}
}

// TS 29.228 §6.3.1 step 5, Unregistered, name identical: "the HSS shall set
// the ... authentication pending flag"; the name and state are kept.
func TestMARUnregisteredSameNameSetsFlagOnly(t *testing.T) {
	sub := assignedSubscriber()
	sub.SCSCFRegState = intp(models.IMSRegStateUnregistered)
	h, store, conn, _ := newMARTest(t, sub)

	runMAR(t, h, newMARRequest(scscfA, scscfPeer, false))

	requireState(t, &store.sarStore, scscfA, models.IMSRegStateUnregistered)
	requireAuthPending(t, store.sub, true)
	if host, _, _, _ := assignmentTarget(store.sub); host != scscfPeer {
		t.Fatalf("stored peer = %q, want %q kept", host, scscfPeer)
	}
	if n := len(sentRTRs(conn)); n != 0 {
		t.Fatalf("%d RTRs sent for an unregistered user", n)
	}
}

// TS 29.228 §8.1: the name is overwritten only if the MAR "is not
// indicating synchronisation failure (i.e. the request does not contain auts
// parameter)".
func TestMARSynchronisationFailureKeepsSCSCFName(t *testing.T) {
	h, store, conn, _ := newMARTest(t, assignedSubscriber())

	if _, err := h.MAR(nil, newMARRequest(scscfB, scscfBPeer, true)); err != nil {
		t.Fatalf("MAR failed: %v", err)
	}
	requireState(t, &store.sarStore, scscfA, models.IMSRegStateRegistered)
	if store.updates != 0 || len(sentRTRs(conn)) != 0 {
		t.Fatalf("updates %d, RTRs %d: want none for a synchronisation failure", store.updates, len(sentRTRs(conn)))
	}
}

// A MAR that fails (here: no AUC) changes nothing.
func TestMARErrorStoresNothing(t *testing.T) {
	h, store, _, _ := newMARTest(t, &models.IMSSubscriber{MSISDN: "16752012832", IMSI: strp("311435000070570")})
	store.auc = nil

	if _, err := h.MAR(nil, newMARRequest(scscfB, scscfBPeer, false)); err == nil {
		t.Fatal("MAR without AUC did not fail")
	}
	if store.updates != 0 {
		t.Fatalf("%d updates stored by a failed MAR", store.updates)
	}
}
