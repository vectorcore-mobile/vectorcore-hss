package cx

import (
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// sarStore applies UpdateIMSSCSCF to the subscriber like the database does.
type sarStore struct {
	cxStore
	updates int
}

func (s *sarStore) UpdateIMSSCSCF(_ context.Context, _ string, u *repository.IMSSCSCFUpdate) error {
	s.updates++
	s.sub.SCSCF, s.sub.SCSCFRealm, s.sub.SCSCFPeer, s.sub.SCSCFTimestamp = u.SCSCF, u.Realm, u.Peer, u.Timestamp
	s.sub.SCSCFPrivateID = u.PrivateID
	if u.RegState != nil {
		v := *u.RegState
		s.sub.SCSCFRegState = &v
	}
	return nil
}

type scscfPublisher struct {
	geored.NoopTypedPublisher
	got []geored.PayloadIMSSCSCF
}

func (p *scscfPublisher) PublishIMSSCSCF(x geored.PayloadIMSSCSCF) { p.got = append(p.got, x) }

const (
	sarIMSI  = "311435000070570"
	scscfA   = "sip:scscf-a.example.net:6060"
	scscfB   = "sip:scscf-b.example.net:6060"
	sarMSISD = "16752012832"
)

func newSARTest(t *testing.T, scscf *string, state *int) (*Handlers, *sarStore, *scscfPublisher) {
	t.Helper()
	loadCxTestDict(t)
	imsi := sarIMSI
	store := &sarStore{cxStore: cxStore{sub: &models.IMSSubscriber{MSISDN: sarMSISD, IMSI: &imsi, SCSCF: scscf, SCSCFRegState: state}}}
	pub := &scscfPublisher{}
	return newCxTestHandlers(store).WithGeored(pub), store, pub
}

func newSARRequest(serverName string, sat int) *diam.Message {
	req := diam.NewRequest(301, AppIDCx, dict.Default) // SAR, TS 29.229 §6.1.3
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("scscf;sar;1"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("scscf.example.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(sarIMSI+"@ims.mnc435.mcc311.3gppnetwork.org"))
	req.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("sip:+"+sarMSISD+"@ims.mnc435.mcc311.3gppnetwork.org"))
	req.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(serverName))
	req.NewAVP(avpServerAssignmentType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(sat))
	return req
}

func requireResultCodeSuccess(t *testing.T, ans *diam.Message) {
	t.Helper()
	rc := findCxAVP(ans, avp.ResultCode, 0)
	if rc == nil || uint32(rc.Data.(datatype.Unsigned32)) != diam.Success {
		t.Fatalf("Result-Code = %v, want DIAMETER_SUCCESS", rc)
	}
}

func requireState(t *testing.T, s *sarStore, scscf string, state int) {
	t.Helper()
	got := ""
	if s.sub.SCSCF != nil {
		got = *s.sub.SCSCF
	}
	if got != scscf {
		t.Fatalf("stored S-CSCF = %q, want %q", got, scscf)
	}
	if s.sub.RegState() != state {
		t.Fatalf("registration state = %d, want %d", s.sub.RegState(), state)
	}
}

func intp(v int) *int       { return &v }
func strp(v string) *string { return &v }

// TS 29.228 §6.1.2.1 step 5, UNREGISTERED_USER with no S-CSCF assigned.
func TestSARUnregisteredUserStoresNameAsUnregistered(t *testing.T) {
	h, store, pub := newSARTest(t, nil, nil)
	ans, err := h.SAR(nil, newSARRequest(scscfA, SATUnregisteredUser))
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	requireResultCodeSuccess(t, ans)
	if findCxAVP(ans, avpUserData, Vendor3GPP) == nil {
		t.Fatal("missing User-Data")
	}
	requireState(t, store, scscfA, models.IMSRegStateUnregistered)
	if len(pub.got) != 1 || pub.got[0].RegState == nil || *pub.got[0].RegState != models.IMSRegStateUnregistered ||
		pub.got[0].SCSCF == nil || *pub.got[0].SCSCF != scscfA {
		t.Fatalf("GeoRed payload = %+v, want S-CSCF %s, state unregistered", pub.got, scscfA)
	}

	// TS 29.228 §6.1.4.1 step 3: "unregistered ... return the S-CSCF name".
	lia, err := h.LIR(nil, newLIRRequest("tel:+"+sarMSISD))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	if a := findCxAVP(lia, avpServerName, Vendor3GPP); a == nil || string(a.Data.(datatype.UTF8String)) != scscfA {
		t.Fatalf("LIR Server-Name = %v, want %s", a, scscfA)
	}
}

// Registered and IMS restoration procedures not supported: "set the
// registration state of the Public identity as unregistered".
func TestSARUnregisteredUserFromSameSCSCFWhileRegistered(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	ans, _ := h.SAR(nil, newSARRequest(scscfA, SATUnregisteredUser))
	requireResultCodeSuccess(t, ans)
	requireState(t, store, scscfA, models.IMSRegStateUnregistered)
}

// Another S-CSCF assigned: DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED with
// the previously assigned S-CSCF name; nothing stored.
func TestSARUnregisteredUserFromOtherSCSCFIsAlreadyRegistered(t *testing.T) {
	h, store, pub := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	ans, err := h.SAR(nil, newSARRequest(scscfB, SATUnregisteredUser))
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterErrorIdentityAlreadyRegistered)
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a == nil || string(a.Data.(datatype.UTF8String)) != scscfA {
		t.Fatalf("Server-Name = %v, want the previously assigned %s", a, scscfA)
	}
	if findCxAVP(ans, avpUserData, Vendor3GPP) != nil {
		t.Fatal("User-Data present with DIAMETER_ERROR_IDENTITY_ALREADY_REGISTERED")
	}
	if store.updates != 0 || len(pub.got) != 0 {
		t.Fatalf("state changed: %d updates, %d GeoRed events", store.updates, len(pub.got))
	}
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
}

func TestSARStateTransitions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		scscf     *string
		state     *int
		sat       int
		wantName  string
		wantState int
	}{
		{"REGISTRATION", nil, nil, SATRegistration, scscfA, models.IMSRegStateRegistered},
		{"RE_REGISTRATION from unregistered", strp(scscfA), intp(models.IMSRegStateUnregistered), SATReRegistration, scscfA, models.IMSRegStateRegistered},
		{"USER_DEREGISTRATION", strp(scscfA), intp(models.IMSRegStateRegistered), SATUserDeregistration, "", models.IMSRegStateNotRegistered},
		{"TIMEOUT_DEREGISTRATION", strp(scscfA), intp(models.IMSRegStateRegistered), SATTimeoutDeregistration, "", models.IMSRegStateNotRegistered},
		{"ADMINISTRATIVE_DEREGISTRATION", strp(scscfA), intp(models.IMSRegStateRegistered), SATAdministrativeDeregistration, "", models.IMSRegStateNotRegistered},
		{"DEREGISTRATION_TOO_MUCH_DATA", strp(scscfA), intp(models.IMSRegStateRegistered), SATDeregistrationTooMuchData, "", models.IMSRegStateNotRegistered},
		{"USER_DEREGISTRATION of an unregistered user", strp(scscfA), intp(models.IMSRegStateUnregistered), SATUserDeregistration, "", models.IMSRegStateNotRegistered},
		{"USER_DEREGISTRATION_STORE_SERVER_NAME", strp(scscfA), intp(models.IMSRegStateRegistered), SATUserDeregistrationStoreServerName, scscfA, models.IMSRegStateUnregistered},
		{"TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME", strp(scscfA), intp(models.IMSRegStateRegistered), SATTimeoutDeregistrationStoreServerName, scscfA, models.IMSRegStateUnregistered},
		{"AUTHENTICATION_FAILURE keeps a registration", strp(scscfA), intp(models.IMSRegStateRegistered), SATAuthenticationFailure, scscfA, models.IMSRegStateRegistered},
		{"AUTHENTICATION_TIMEOUT clears the name when not registered", strp(scscfA), intp(models.IMSRegStateNotRegistered), SATAuthenticationTimeout, "", models.IMSRegStateNotRegistered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := newSARTest(t, tc.scscf, tc.state)
			ans, err := h.SAR(nil, newSARRequest(scscfA, tc.sat))
			if err != nil {
				t.Fatalf("SAR failed: %v", err)
			}
			requireResultCodeSuccess(t, ans)
			requireState(t, store, tc.wantName, tc.wantState)
		})
	}
}
