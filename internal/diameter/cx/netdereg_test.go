package cx

import (
	"context"
	"errors"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// listStore adds the subscriber list to sarStore for IFCProfileChanged.
type listStore struct {
	sarStore
	all []models.IMSSubscriber
}

func (s *listStore) ListAllIMSSubscribers(context.Context) ([]models.IMSSubscriber, error) {
	return s.all, nil
}

func newNetDeregTest(t *testing.T, sub *models.IMSSubscriber, answer func(*diam.Message) *diam.Message) (*Handlers, *listStore, *fakeConn) {
	t.Helper()
	h, conn := newRTRPPRTest(t, answer)
	ifc := *testIFC
	ifc.IFCProfileID = 7
	if sub != nil {
		sub.IFCProfileID = intp(7)
	}
	store := &listStore{sarStore: sarStore{cxStore: cxStore{sub: sub, ifc: &ifc}}}
	h.store = store
	h.async = func(f func()) { f() } // run the background work inline
	return h, store, conn
}

func rtrReason(t *testing.T, req *diam.Message) int {
	t.Helper()
	if req.Header.CommandCode != cmdRTR {
		t.Fatalf("command %d, want RTR", req.Header.CommandCode)
	}
	for _, c := range findCxAVP(req, avpDeregistrationReason, Vendor3GPP).Data.(*diam.GroupedAVP).AVP {
		if c.Code == avpReasonCode {
			return int(c.Data.(datatype.Enumerated))
		}
	}
	t.Fatal("no Reason-Code")
	return -1
}

func unregisteredSubscriber() *models.IMSSubscriber {
	sub := assignedSubscriber()
	sub.SCSCFRegState = intp(models.IMSRegStateUnregistered)
	return sub
}

// An RTA listing an emergency registered identity (TS 29.229 §6.3.57).
func answerEmergency(req *diam.Message) *diam.Message {
	ans := answerWith(diam.UnableToComply, 0)(req)
	ans.NewAVP(avpIdentityWithEmergencyRegistration, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(privateID)),
		diam.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("tel:16752012832")),
	}})
	return ans
}

// TS 29.228 §6.1.3.1 PERMANENT_TERMINATION on subscription cancellation;
// a refusal does not matter (the row is already gone).
func TestSubscriberDeletedSendsPermanentTermination(t *testing.T) {
	h, store, conn := newNetDeregTest(t, nil, answerWith(0, DiameterErrorUserUnknown))
	h.SubscriberDeleted(*assignedSubscriber())
	if len(conn.sent) != 1 {
		t.Fatalf("%d requests, want one RTR", len(conn.sent))
	}
	if r := rtrReason(t, conn.sent[0]); r != RTRReasonPermanentTermination {
		t.Fatalf("Reason-Code %d, want PERMANENT_TERMINATION", r)
	}
	requireCommonRequest(t, conn.sent[0])
	if store.updates != 0 {
		t.Fatal("state written for a deleted subscriber")
	}
}

func TestSubscriberDeletedWithoutSCSCFSendsNothing(t *testing.T) {
	h, _, conn := newNetDeregTest(t, nil, answerWith(diam.Success, 0))
	sub := assignedSubscriber()
	sub.SCSCF = nil
	h.SubscriberDeleted(*sub)
	if len(conn.sent) != 0 {
		t.Fatal("RTR sent for a subscriber with no S-CSCF")
	}
}

// §6.1.3.1 SERVER_CHANGE: "The HSS shall set the registration state to 'Not
// Registered' and clear the S-CSCF name", whatever the RTA says; the RTR
// still goes to the S-CSCF that held the assignment.
func TestDeregisterServerChange(t *testing.T) {
	h, store, conn := newNetDeregTest(t, assignedSubscriber(), answerWith(diam.UnableToComply, 0))
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonServerChange); err != nil {
		t.Fatalf("Deregister: %v", err)
	}
	if len(conn.sent) != 1 || rtrReason(t, conn.sent[0]) != RTRReasonServerChange {
		t.Fatalf("want one RTR SERVER_CHANGE, sent %d", len(conn.sent))
	}
	requireCommonRequest(t, conn.sent[0])
	if store.sub.SCSCF != nil || store.sub.SCSCFPeer != nil || store.sub.SCSCFPrivateID != nil {
		t.Fatalf("S-CSCF assignment kept: %+v", store.sub)
	}
	requireState(t, &store.sarStore, "", models.IMSRegStateNotRegistered)
}

// §6.1.3.1: REMOVE_S-CSCF is for an unregistered Public Identity only.
func TestDeregisterRemoveSCSCFRefusedWhenRegistered(t *testing.T) {
	h, store, conn := newNetDeregTest(t, assignedSubscriber(), answerWith(diam.Success, 0))
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonRemoveSCSCF); !errors.Is(err, ErrNotUnregistered) {
		t.Fatalf("error = %v, want ErrNotUnregistered", err)
	}
	if len(conn.sent) != 0 || store.updates != 0 {
		t.Fatal("RTR sent or state changed")
	}
}

func TestDeregisterRemoveSCSCF(t *testing.T) {
	h, store, conn := newNetDeregTest(t, unregisteredSubscriber(), answerWith(diam.Success, 0))
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonRemoveSCSCF); err != nil {
		t.Fatalf("Deregister: %v", err)
	}
	if len(conn.sent) != 1 || rtrReason(t, conn.sent[0]) != RTRReasonRemoveSCSCF {
		t.Fatal("want one RTR REMOVE_S-CSCF")
	}
	if store.sub.SCSCF != nil {
		t.Fatal("S-CSCF name kept")
	}
	requireState(t, &store.sarStore, "", models.IMSRegStateNotRegistered)
}

// §6.1.3.1 REMOVE_S-CSCF: identities in Identities with Emergency
// Registrations keep their registration state and S-CSCF name.
func TestDeregisterRemoveSCSCFKeepsEmergencyRegistration(t *testing.T) {
	h, store, _ := newNetDeregTest(t, unregisteredSubscriber(), answerEmergency)
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonRemoveSCSCF); err != nil {
		t.Fatalf("Deregister: %v", err)
	}
	if store.updates != 0 || store.sub.SCSCF == nil {
		t.Fatal("emergency registered identity de-registered in the HSS")
	}
	requireState(t, &store.sarStore, scscfA, models.IMSRegStateUnregistered)
}

func TestDeregisterNotAssigned(t *testing.T) {
	sub := assignedSubscriber()
	sub.SCSCF = nil
	h, _, conn := newNetDeregTest(t, sub, answerWith(diam.Success, 0))
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonServerChange); !errors.Is(err, ErrNotAssigned) {
		t.Fatalf("error = %v, want ErrNotAssigned", err)
	}
	if err := h.Deregister(context.Background(), "16752012832", RTRReasonPermanentTermination); err == nil {
		t.Fatal("PERMANENT_TERMINATION accepted by the deregister action")
	}
	if len(conn.sent) != 0 {
		t.Fatal("RTR sent")
	}
}

// §6.2.2: PPR to the assigned S-CSCF, registered or unregistered; nothing
// for a subscriber with no S-CSCF name. DIAMETER_ERROR_USER_UNKNOWN is
// logged, not retried.
func TestProfileChangedSendsPPR(t *testing.T) {
	h, _, conn := newNetDeregTest(t, unregisteredSubscriber(), answerWith(0, DiameterErrorUserUnknown))
	h.ProfileChanged("16752012832")
	if len(conn.sent) != 1 || conn.sent[0].Header.CommandCode != cmdPPR {
		t.Fatalf("want one PPR, sent %d", len(conn.sent))
	}
	requireCommonRequest(t, conn.sent[0])

	h2, store2, conn2 := newNetDeregTest(t, assignedSubscriber(), answerWith(diam.Success, 0))
	store2.sub.SCSCF = nil
	h2.ProfileChanged("16752012832")
	if len(conn2.sent) != 0 {
		t.Fatal("PPR sent to a subscriber with no S-CSCF")
	}
}

func TestIFCProfileChangedPushesToAssignedUsers(t *testing.T) {
	h, store, conn := newNetDeregTest(t, nil, answerWith(diam.Success, 0))
	assigned := *assignedSubscriber()
	assigned.IFCProfileID = intp(7)
	other := assigned
	other.MSISDN, other.IFCProfileID = "16752012833", intp(8)
	idle := assigned
	idle.MSISDN, idle.SCSCF = "16752012834", nil
	store.all = []models.IMSSubscriber{assigned, other, idle}
	h.IFCProfileChanged(7)
	if len(conn.sent) != 1 || conn.sent[0].Header.CommandCode != cmdPPR {
		t.Fatalf("want one PPR (assigned user of profile 7), sent %d", len(conn.sent))
	}
}
