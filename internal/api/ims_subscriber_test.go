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
