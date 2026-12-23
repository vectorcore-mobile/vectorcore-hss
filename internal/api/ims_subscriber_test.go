package api

import (
	"context"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func sptr(s string) *string { return &s }
func iptr(i int) *int       { return &i }

// An update sent by the web UI carries only msisdn, imsi and ifc_profile_id.
// It must not wipe the S-CSCF assignment, Cx registration state or P-CSCF
// data the HSS keeps from signalling (TS 29.228 §6.1.2.1).
func TestUpdateIMSSubscriberKeepsNetworkState(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()

	p1 := models.IFCProfile{Name: "one", XMLData: "<a/>"}
	p2 := models.IFCProfile{Name: "two", XMLData: "<b/>"}
	mustCreate(t, s.db, &p1)
	mustCreate(t, s.db, &p2)
	sub := models.IMSSubscriber{
		MSISDN: "16752012832", IMSI: sptr("311435000070570"), IFCProfileID: &p1.IFCProfileID,
		SCSCF: sptr("sip:scscf.example.net:6060"), SCSCFPeer: sptr("scscf.example.net"), SCSCFRealm: sptr("example.net"),
		SCSCFPrivateID: sptr("311435000070570@ims.mnc435.mcc311.3gppnetwork.org"), SCSCFRegState: iptr(models.IMSRegStateRegistered),
		PCSCF: sptr("sip:pcscf.example.net"), PCSCFPeer: sptr("pcscf.example.net"),
	}
	mustCreate(t, s.db, &sub)

	body := &models.IMSSubscriber{MSISDN: "16752012832", IMSI: sptr("311435000070570"), IFCProfileID: &p2.IFCProfileID}
	if _, err := s.updateIMSSubscriber(ctx, &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID, Body: body}); err != nil {
		t.Fatalf("update: %v", err)
	}

	var got models.IMSSubscriber
	if err := s.db.First(&got, sub.IMSSubscriberID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got.IFCProfileID == nil || *got.IFCProfileID != p2.IFCProfileID {
		t.Fatalf("ifc_profile_id not updated: %v", got.IFCProfileID)
	}
	for name, v := range map[string]*string{"scscf": got.SCSCF, "scscf_peer": got.SCSCFPeer, "scscf_realm": got.SCSCFRealm,
		"scscf_private_id": got.SCSCFPrivateID, "pcscf": got.PCSCF, "pcscf_peer": got.PCSCFPeer} {
		if v == nil || *v == "" {
			t.Fatalf("%s wiped by the update", name)
		}
	}
	if got.RegState() != models.IMSRegStateRegistered {
		t.Fatalf("registration state = %d, want registered", got.RegState())
	}
}

type cxRecorder struct {
	deleted  []string
	profiles []string
	ifcs     []int
	dereg    []int
	err      error
}

func (r *cxRecorder) IMSSubscriberDeleted(sub models.IMSSubscriber) {
	r.deleted = append(r.deleted, sub.MSISDN)
}
func (r *cxRecorder) IMSProfileChanged(msisdn string) { r.profiles = append(r.profiles, msisdn) }
func (r *cxRecorder) IFCProfileChanged(id int)        { r.ifcs = append(r.ifcs, id) }
func (r *cxRecorder) IMSDeregister(_ context.Context, _ string, reason int) error {
	r.dereg = append(r.dereg, reason)
	return r.err
}

func assignedIMSSub(t *testing.T, s *Server) (models.IMSSubscriber, models.IFCProfile, models.IFCProfile) {
	t.Helper()
	p1 := models.IFCProfile{Name: "one", XMLData: "<a/>"}
	p2 := models.IFCProfile{Name: "two", XMLData: "<b/>"}
	mustCreate(t, s.db, &p1)
	mustCreate(t, s.db, &p2)
	sub := models.IMSSubscriber{MSISDN: "16752012832", IMSI: sptr("311435000070570"), IFCProfileID: &p1.IFCProfileID,
		SCSCF: sptr("sip:scscf.example.net:6060"), SCSCFRegState: iptr(models.IMSRegStateRegistered)}
	mustCreate(t, s.db, &sub)
	return sub, p1, p2
}

// TS 29.228 §6.2.2: a changed user profile is pushed; the IMSI is never
// changed through PPR.
func TestUpdateIMSSubscriberPPRTriggers(t *testing.T) {
	s := newTestServer(t)
	cx := &cxRecorder{}
	s.WithCx(cx)
	sub, p1, p2 := assignedIMSSub(t, s)
	upd := func(b models.IMSSubscriber) {
		t.Helper()
		if _, err := s.updateIMSSubscriber(context.Background(), &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID, Body: &b}); err != nil {
			t.Fatalf("update: %v", err)
		}
	}
	upd(models.IMSSubscriber{MSISDN: "16752012832", IMSI: sptr("311435000070570"), IFCProfileID: &p1.IFCProfileID})
	if len(cx.profiles) != 0 {
		t.Fatal("PPR for an unchanged profile")
	}
	upd(models.IMSSubscriber{MSISDN: "16752012832", IMSI: sptr("311435000070570"), IFCProfileID: &p2.IFCProfileID})
	if len(cx.profiles) != 1 {
		t.Fatal("no PPR after the iFC profile changed")
	}
	upd(models.IMSSubscriber{MSISDN: "16752012832", IMSI: sptr("311435000070999"), IFCProfileID: &p1.IFCProfileID})
	if len(cx.profiles) != 1 {
		t.Fatal("PPR sent with a changed IMSI")
	}
}

func TestDeleteIMSSubscriberSendsRTR(t *testing.T) {
	s := newTestServer(t)
	cx := &cxRecorder{}
	s.WithCx(cx)
	sub, _, _ := assignedIMSSub(t, s)
	if _, err := s.deleteIMSSubscriber(context.Background(), &IMSSubscriberIDInput{ID: sub.IMSSubscriberID}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(cx.deleted) != 1 || cx.deleted[0] != sub.MSISDN {
		t.Fatalf("RTR notifications = %v", cx.deleted)
	}
}

func TestUpdateIFCProfilePushesProfile(t *testing.T) {
	s := newTestServer(t)
	cx := &cxRecorder{}
	s.WithCx(cx)
	_, p1, _ := assignedIMSSub(t, s)
	body := p1
	body.XMLData = "<c/>"
	if _, err := s.updateIFCProfile(context.Background(), &IFCProfileUpdateInput{ID: p1.IFCProfileID, Body: &body}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(cx.ifcs) != 1 || cx.ifcs[0] != p1.IFCProfileID {
		t.Fatalf("PPR notifications = %v", cx.ifcs)
	}
}

func TestDeregisterIMSSubscriberReasons(t *testing.T) {
	s := newTestServer(t)
	cx := &cxRecorder{}
	s.WithCx(cx)
	if _, err := s.deregisterIMSSubscriber(context.Background(), &IMSDeregisterInput{MSISDN: "16752012832"}); err != nil {
		t.Fatalf("deregister: %v", err)
	}
	if _, err := s.deregisterIMSSubscriber(context.Background(), &IMSDeregisterInput{MSISDN: "16752012832", Reason: "remove_scscf"}); err != nil {
		t.Fatalf("deregister: %v", err)
	}
	if len(cx.dereg) != 2 || cx.dereg[0] != 2 || cx.dereg[1] != 3 {
		t.Fatalf("reasons = %v, want [SERVER_CHANGE REMOVE_S-CSCF]", cx.dereg)
	}
	cx.err = ErrCxNotUnregistered
	if _, err := s.deregisterIMSSubscriber(context.Background(), &IMSDeregisterInput{MSISDN: "16752012832", Reason: "remove_scscf"}); err == nil {
		t.Fatal("refusal not reported")
	}
}

// A changed display name is part of the user profile: it is stored and pushed
// (TS 29.228 §6.2.2, Annex B.2.1). A blank name clears it.
func TestUpdateIMSSubscriberDisplayName(t *testing.T) {
	s := newTestServer(t)
	cx := &cxRecorder{}
	s.WithCx(cx)
	sub, p1, _ := assignedIMSSub(t, s)
	for i, c := range []struct {
		name *string
		want string
		pprs int
	}{
		{sptr(" Test Name "), "Test Name", 1},
		{sptr("Test Name"), "Test Name", 1},
		{sptr("Other Name"), "Other Name", 2},
		{sptr("  "), "", 3},
		{nil, "", 3},
	} {
		body := &models.IMSSubscriber{MSISDN: sub.MSISDN, IMSI: sub.IMSI, IFCProfileID: &p1.IFCProfileID, DisplayName: c.name}
		if _, err := s.updateIMSSubscriber(context.Background(), &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID, Body: body}); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		var got models.IMSSubscriber
		if err := s.db.First(&got, sub.IMSSubscriberID).Error; err != nil {
			t.Fatal(err)
		}
		name := ""
		if got.DisplayName != nil {
			name = *got.DisplayName
		}
		if name != c.want || len(cx.profiles) != c.pprs {
			t.Errorf("step %d: name %q, %d PPRs; want %q, %d", i, name, len(cx.profiles), c.want, c.pprs)
		}
	}
}

func TestIMSSubscriberDisplayNameRefused(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	sub, _, _ := assignedIMSSub(t, s)
	for _, name := range []string{"1234567890123456", "a\r\nb", "a\tb", "a\x7f", "Jos\u00e9"} {
		if _, err := s.createIMSSubscriber(ctx, &IMSSubscriberCreateInput{Body: &models.IMSSubscriber{MSISDN: "15551230001", DisplayName: sptr(name)}}); err == nil {
			t.Errorf("create accepted %q", name)
		}
		if _, err := s.updateIMSSubscriber(ctx, &IMSSubscriberUpdateInput{ID: sub.IMSSubscriberID, Body: &models.IMSSubscriber{MSISDN: sub.MSISDN, DisplayName: sptr(name)}}); err == nil {
			t.Errorf("update accepted %q", name)
		}
	}
	if _, err := s.createIMSSubscriber(ctx, &IMSSubscriberCreateInput{Body: &models.IMSSubscriber{MSISDN: "15551230001", DisplayName: sptr("123456789012345")}}); err != nil {
		t.Errorf("15 characters refused: %v", err)
	}
}
