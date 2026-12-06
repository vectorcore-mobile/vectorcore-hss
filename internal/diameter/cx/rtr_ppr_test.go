package cx

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// fakeConn records what is written and answers each request through answer.
type fakeConn struct {
	diam.Conn
	mu     sync.Mutex
	sent   []*diam.Message
	answer func(req *diam.Message) *diam.Message // nil: never answer
	h      *Handlers
}

func (c *fakeConn) Write(b []byte) (int, error) {
	req, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent = append(c.sent, req)
	c.mu.Unlock()
	if c.answer != nil {
		go c.h.HandleAnswer(nil, c.answer(req))
	}
	return len(b), nil
}

type fakePeers map[string]diam.Conn

func (p fakePeers) GetConn(host string) (diam.Conn, bool) { c, ok := p[host]; return c, ok }

// answerWith builds an answer to req carrying its IDs and Session-Id.
func answerWith(resultCode, experimental uint32) func(*diam.Message) *diam.Message {
	return func(req *diam.Message) *diam.Message {
		ans := diam.NewMessage(req.Header.CommandCode, req.Header.CommandFlags&^diam.RequestFlag, AppIDCx,
			req.Header.HopByHopID, req.Header.EndToEndID, dict.Default)
		sid, _ := req.FindAVP(avp.SessionID, 0)
		ans.AddAVP(sid)
		if resultCode != 0 {
			ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode))
		} else {
			ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(experimental)),
			}})
		}
		return ans
	}
}

const (
	scscfPeer  = "scscf-a.example.net"
	scscfRealm = "example.net"
	privateID  = "311435000070570@ims.mnc435.mcc311.3gppnetwork.org"
)

func assignedSubscriber() *models.IMSSubscriber {
	return &models.IMSSubscriber{
		MSISDN: "16752012832", IMSI: strp("311435000070570"),
		SCSCF: strp(scscfA), SCSCFPeer: strp(scscfPeer), SCSCFRealm: strp(scscfRealm),
		SCSCFPrivateID: strp(privateID), SCSCFRegState: intp(models.IMSRegStateRegistered),
	}
}

var testIFC = &models.IFCProfile{XMLData: `<PublicIdentity><Identity>sip:{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>
<PublicIdentity> <Identity> tel:{msisdn} </Identity> </PublicIdentity>`}

func newRTRPPRTest(t *testing.T, answer func(*diam.Message) *diam.Message) (*Handlers, *fakeConn) {
	t.Helper()
	loadCxTestDict(t)
	conn := &fakeConn{answer: answer}
	h := newCxTestHandlers(&cxStore{})
	h.peers = fakePeers{scscfPeer: conn}
	h.mcc, h.mnc = "311", "435"
	conn.h = h
	return h, conn
}

func avpString(t *testing.T, m *diam.Message, code, vendor uint32) string {
	t.Helper()
	a := findCxAVP(m, code, vendor)
	if a == nil {
		t.Fatalf("missing AVP %d", code)
	}
	switch v := a.Data.(type) {
	case datatype.UTF8String:
		return string(v)
	case datatype.DiameterIdentity:
		return string(v)
	case datatype.OctetString:
		return string(v)
	}
	t.Fatalf("AVP %d has type %T", code, a.Data)
	return ""
}

// Mandatory AVPs common to RTR and PPR (TS 29.229 §6.1.9, §6.1.11; TS 29.228
// tables 6.1.3.1, 6.2.2.1).
func requireCommonRequest(t *testing.T, req *diam.Message) {
	t.Helper()
	if req.Header.CommandFlags&diam.ProxiableFlag == 0 {
		t.Fatal("'P' bit not set (PXY)")
	}
	vsai := findCxAVP(req, avp.VendorSpecificApplicationID, 0)
	if vsai == nil {
		t.Fatal("missing Vendor-Specific-Application-Id")
	}
	if findCxAVP(req, avp.AuthSessionState, 0) == nil {
		t.Fatal("missing Auth-Session-State")
	}
	if got := avpString(t, req, avp.DestinationHost, 0); got != scscfPeer {
		t.Fatalf("Destination-Host = %q, want the SAR Origin-Host %q", got, scscfPeer)
	}
	if got := avpString(t, req, avp.DestinationRealm, 0); got != scscfRealm {
		t.Fatalf("Destination-Realm = %q, want %q", got, scscfRealm)
	}
	if got := avpString(t, req, avp.UserName, 0); got != privateID {
		t.Fatalf("User-Name = %q, want the SAR Private Identity %q", got, privateID)
	}
}

func TestSendRTRFormatAndAnswer(t *testing.T) {
	h, conn := newRTRPPRTest(t, answerWith(0, DiameterErrorUserUnknown))
	res, err := h.SendRTR(context.Background(), assignedSubscriber(), testIFC, RTRReasonPermanentTermination, "bye")
	if err != nil {
		t.Fatalf("SendRTR: %v", err)
	}
	if res.ExperimentalResultCode != DiameterErrorUserUnknown || res.Success() {
		t.Fatalf("result = %v, want Experimental-Result-Code %d", res, DiameterErrorUserUnknown)
	}
	req := conn.sent[0]
	if req.Header.CommandCode != cmdRTR {
		t.Fatalf("command %d, want RTR", req.Header.CommandCode)
	}
	requireCommonRequest(t, req)
	var publics []string
	for _, a := range req.AVP {
		if a.Code == avpPublicIdentity && a.VendorID == Vendor3GPP {
			publics = append(publics, string(a.Data.(datatype.UTF8String)))
		}
	}
	want := []string{"sip:16752012832@ims.mnc435.mcc311.3gppnetwork.org", "tel:16752012832"}
	if !reflect.DeepEqual(publics, want) {
		t.Fatalf("Public-Identity = %v, want %v", publics, want)
	}
	reason := findCxAVP(req, avpDeregistrationReason, Vendor3GPP)
	if reason == nil {
		t.Fatal("missing Deregistration-Reason")
	}
	gotCode := -1
	for _, c := range reason.Data.(*diam.GroupedAVP).AVP {
		if c.Code == avpReasonCode {
			gotCode = int(c.Data.(datatype.Enumerated))
		}
	}
	if gotCode != RTRReasonPermanentTermination {
		t.Fatalf("Reason-Code = %d, want %d", gotCode, RTRReasonPermanentTermination)
	}
}

func TestSendPPRFormatAndAnswer(t *testing.T) {
	h, conn := newRTRPPRTest(t, answerWith(diam.Success, 0))
	res, err := h.SendPPR(context.Background(), assignedSubscriber(), testIFC)
	if err != nil {
		t.Fatalf("SendPPR: %v", err)
	}
	if !res.Success() {
		t.Fatalf("result = %v, want DIAMETER_SUCCESS", res)
	}
	req := conn.sent[0]
	if req.Header.CommandCode != cmdPPR {
		t.Fatalf("command %d, want PPR", req.Header.CommandCode)
	}
	requireCommonRequest(t, req)
	if ud := avpString(t, req, avpUserData, Vendor3GPP); !strings.Contains(ud, "<IMSSubscription>") || !strings.Contains(ud, "tel:16752012832") {
		t.Fatalf("User-Data is not the user profile: %s", ud)
	}
}

func TestSendRTRPPRWithoutAssignment(t *testing.T) {
	h, conn := newRTRPPRTest(t, answerWith(diam.Success, 0))
	sub := assignedSubscriber()
	sub.SCSCFPrivateID = nil // a row stored before the Private Identity was kept
	if _, err := h.SendRTR(context.Background(), sub, testIFC, RTRReasonPermanentTermination, ""); !errors.Is(err, ErrNoAssignment) {
		t.Fatalf("SendRTR error = %v, want ErrNoAssignment", err)
	}
	if _, err := h.SendPPR(context.Background(), sub, testIFC); !errors.Is(err, ErrNoAssignment) {
		t.Fatalf("SendPPR error = %v, want ErrNoAssignment", err)
	}
	if len(conn.sent) != 0 {
		t.Fatalf("%d requests sent without an assignment", len(conn.sent))
	}
}

func TestSendRTRNoAnswer(t *testing.T) {
	h, _ := newRTRPPRTest(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := h.SendRTR(ctx, assignedSubscriber(), testIFC, RTRReasonPermanentTermination, ""); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("error = %v, want ErrNoAnswer", err)
	}
	if n := len(h.pending); n != 0 {
		t.Fatalf("%d pending requests left behind", n)
	}
}

// Table 6.1.3.1: Public-Identity is mandatory with NEW_SERVER_ASSIGNED.
func TestSendRTRNewServerAssignedNeedsPublicIdentity(t *testing.T) {
	h, conn := newRTRPPRTest(t, answerWith(diam.Success, 0))
	if _, err := h.SendRTR(context.Background(), assignedSubscriber(), nil, RTRReasonNewServerAssigned, ""); err == nil {
		t.Fatal("RTR NEW_SERVER_ASSIGNED sent without a Public-Identity")
	}
	if len(conn.sent) != 0 {
		t.Fatal("request sent")
	}
}

// The SAR stores what RTR/PPR are addressed with.
func TestSARStoresAssignmentForRTRPPR(t *testing.T) {
	h, store, pub := newSARTest(t, nil, nil)
	if _, err := h.SAR(nil, newSARRequest(scscfA, SATRegistration)); err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	host, realm, priv, err := assignmentTarget(store.sub)
	if err != nil {
		t.Fatalf("assignment not stored: %v (%+v)", err, store.sub)
	}
	if host != "scscf.example.net" || realm != "example.net" || priv != sarIMSI+"@ims.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("stored host %q realm %q private %q", host, realm, priv)
	}
	if p := pub.got[0]; p.Peer == nil || *p.Peer != host || p.PrivateID == nil || *p.PrivateID != priv || p.Realm == nil || *p.Realm != realm {
		t.Fatalf("GeoRed payload = %+v", p)
	}

	// Deregistration clears it.
	if _, err := h.SAR(nil, newSARRequest(scscfA, SATUserDeregistration)); err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	if store.sub.SCSCFPeer != nil || store.sub.SCSCFRealm != nil || store.sub.SCSCFPrivateID != nil {
		t.Fatalf("assignment kept after deregistration: %+v", store.sub)
	}
}
