package cx

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/basedict"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// cxStore is a repository fake holding a single IMS subscriber.
type cxStore struct {
	repository.Repository
	sub *models.IMSSubscriber
	ifc *models.IFCProfile
	err error // returned by the subscriber lookups when set
}

func (s *cxStore) GetIFCProfileByID(_ context.Context, id int) (*models.IFCProfile, error) {
	if s.ifc != nil && s.ifc.IFCProfileID == id {
		return s.ifc, nil
	}
	return nil, repository.ErrNotFound
}

func (s *cxStore) GetIMSSubscriberByMSISDN(_ context.Context, msisdn string) (*models.IMSSubscriber, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.sub != nil && s.sub.MSISDN == msisdn {
		return s.sub, nil
	}
	return nil, repository.ErrNotFound
}

func (s *cxStore) GetIMSSubscriberByIMSI(_ context.Context, imsi string) (*models.IMSSubscriber, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.sub != nil && s.sub.IMSI != nil && *s.sub.IMSI == imsi {
		return s.sub, nil
	}
	return nil, repository.ErrNotFound
}

func loadCxTestDict(t *testing.T) {
	t.Helper()
	if err := basedict.Load(); err != nil {
		t.Fatalf("load base dict: %v", err)
	}
	if err := LoadDict(); err != nil {
		t.Fatalf("load cx dict: %v", err)
	}
}

func newCxTestHandlers(store repository.Repository) *Handlers {
	return NewHandlers(&config.Config{
		HSS: config.HSSConfig{OriginHost: "hss.example.net", OriginRealm: "example.net"},
	}, store, zap.NewNop(), nil)
}

func newLIRRequest(publicIdentity string) *diam.Message {
	msg := diam.NewRequest(302, AppIDCx, dict.Default) // LIR, TS 29.229 §6.1.5
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("icscf;lir;1"))
	msg.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("icscf.example.net"))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	msg.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(publicIdentity))
	return msg
}

func findCxAVP(m *diam.Message, code, vendor uint32) *diam.AVP {
	for _, a := range m.AVP {
		if a.Code == code && a.VendorID == vendor {
			return a
		}
	}
	return nil
}

// TS 29.228 §6.1.4.1 step 3: Server-Name "shall contain the SIP URI of the
// server". A blank stored S-CSCF name (left by a failed SAR) is not one and
// must not be returned.
func TestLIRBlankStoredSCSCFNameIsNotReturned(t *testing.T) {
	loadCxTestDict(t)
	blank := ""
	store := &cxStore{sub: &models.IMSSubscriber{MSISDN: "16752012832", SCSCF: &blank}}

	ans, err := newCxTestHandlers(store).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	if a := findCxAVP(ans, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("Server-Name returned for a blank stored S-CSCF name: %v", a.Data)
	}
	requireExperimentalResult(t, ans, DiameterErrorIdentityNotRegistered)
}

func TestLIRStoredSCSCFNameIsReturned(t *testing.T) {
	loadCxTestDict(t)
	name := "sip:scscf.example.net:6060"
	store := &cxStore{sub: &models.IMSSubscriber{MSISDN: "16752012832", SCSCF: &name}}

	ans, err := newCxTestHandlers(store).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	a := findCxAVP(ans, avpServerName, Vendor3GPP)
	if a == nil {
		t.Fatal("missing Server-Name")
	}
	if got := string(a.Data.(datatype.UTF8String)); got != name {
		t.Fatalf("Server-Name = %q, want %q", got, name)
	}
}

func requireExperimentalResult(t *testing.T, ans *diam.Message, want uint32) {
	t.Helper()
	if a := findCxAVP(ans, avp.ResultCode, 0); a != nil {
		t.Fatalf("Result-Code %v present, want Experimental-Result-Code %d", a.Data, want)
	}
	er := findCxAVP(ans, avp.ExperimentalResult, 0)
	if er == nil {
		t.Fatalf("missing Experimental-Result, want %d", want)
	}
	for _, c := range er.Data.(*diam.GroupedAVP).AVP {
		if c.Code == avp.ExperimentalResultCode {
			if got := uint32(c.Data.(datatype.Unsigned32)); got != want {
				t.Fatalf("Experimental-Result-Code = %d, want %d", got, want)
			}
			return
		}
	}
	t.Fatalf("Experimental-Result without Experimental-Result-Code, want %d", want)
}

// ifcXML wraps one trigger point (or none) in an InitialFilterCriteria.
func ifcXML(ppi, trigger string) string {
	return "<InitialFilterCriteria><Priority>10</Priority>" + ppi + trigger +
		"<ApplicationServer><ServerName>sip:as.example.net</ServerName></ApplicationServer></InitialFilterCriteria>"
}

func spt(negated, group int, cond string) string {
	return fmt.Sprintf("<SPT><ConditionNegated>%d</ConditionNegated><Group>%d</Group>%s</SPT>", negated, group, cond)
}

const (
	scOrigReg   = "<SessionCase>0</SessionCase>"
	scTermReg   = "<SessionCase>1</SessionCase>"
	scTermUnreg = "<SessionCase>2</SessionCase>"
	mInvite     = "<Method>INVITE</Method>"
)

func cnf(spts ...string) string {
	return "<TriggerPoint><ConditionTypeCNF>1</ConditionTypeCNF>" + strings.Join(spts, "") + "</TriggerPoint>"
}

func dnf(spts ...string) string {
	return "<TriggerPoint><ConditionTypeCNF>0</ConditionTypeCNF>" + strings.Join(spts, "") + "</TriggerPoint>"
}

// TS 29.228 §6.1.4.1 step 3 with Annex B.2.2, B.2.3 and C.
func TestHasTerminatingUnregisteredService(t *testing.T) {
	for _, tc := range []struct {
		name string
		ifcs string
		want bool
	}{
		{"no iFC", "", false},
		{"SessionCase TERMINATING_UNREGISTERED", ifcXML("", cnf(spt(0, 1, scTermUnreg), spt(0, 2, mInvite))), true},
		{"SessionCase TERMINATING_REGISTERED only", ifcXML("", cnf(spt(0, 1, scTermReg), spt(0, 2, mInvite))), false},
		{"CNF: TERMINATING_UNREGISTERED ORed with ORIGINATING", ifcXML("", cnf(spt(0, 1, scOrigReg), spt(0, 1, scTermUnreg))), true},
		{"negated SessionCase ORIGINATING_REGISTERED", ifcXML("", cnf(spt(1, 1, scOrigReg))), true},
		{"negated SessionCase TERMINATING_UNREGISTERED", ifcXML("", cnf(spt(1, 1, scTermUnreg))), false},
		{"no SessionCase SPT", ifcXML("", cnf(spt(0, 1, mInvite))), true},
		{"no TriggerPoint: unconditional", ifcXML("", ""), true},
		{"ProfilePartIndicator REGISTERED, no TriggerPoint", ifcXML("<ProfilePartIndicator>0</ProfilePartIndicator>", ""), false},
		{"ProfilePartIndicator UNREGISTERED", ifcXML("<ProfilePartIndicator>1</ProfilePartIndicator>", cnf(spt(0, 1, scTermUnreg))), true},
		{"DNF: one ANDed group can match", ifcXML("", dnf(spt(0, 1, scOrigReg), spt(0, 1, mInvite), spt(0, 2, scTermUnreg))), true},
		{"DNF: every ANDed group has a false SessionCase", ifcXML("", dnf(spt(0, 1, scOrigReg), spt(0, 2, scTermReg), spt(0, 2, mInvite))), false},
		{"second iFC matches", ifcXML("", cnf(spt(0, 1, scOrigReg))) + ifcXML("", cnf(spt(0, 1, scTermUnreg))), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hasTerminatingUnregisteredService(cxProfile(tc.ifcs))
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func cxProfile(ifcs string) string {
	imsi := "311435000070570"
	return ims.BuildCxUserData(&models.IMSSubscriber{MSISDN: "16752012832", IMSI: &imsi},
		&models.IFCProfile{XMLData: ifcs}, "311", "435")
}

func noSCSCFStore(ifcs string) *cxStore {
	id := 7
	return &cxStore{
		sub: &models.IMSSubscriber{MSISDN: "16752012832", IFCProfileID: &id},
		ifc: &models.IFCProfile{IFCProfileID: id, XMLData: ifcs},
	}
}

func TestLIRNoSCSCFWithoutUnregisteredServicesIsNotRegistered(t *testing.T) {
	loadCxTestDict(t)
	ans, err := newCxTestHandlers(noSCSCFStore(ifcXML("", cnf(spt(0, 1, scTermReg))))).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterErrorIdentityNotRegistered)
	if findCxAVP(ans, avpServerName, Vendor3GPP) != nil || findCxAVP(ans, avpServerCapabilities, Vendor3GPP) != nil {
		t.Fatal("Server-Name or Server-Capabilities present with DIAMETER_ERROR_IDENTITY_NOT_REGISTERED")
	}
}

func TestLIRNoSCSCFWithoutIFCProfileIsNotRegistered(t *testing.T) {
	loadCxTestDict(t)
	store := &cxStore{sub: &models.IMSSubscriber{MSISDN: "16752012832"}}
	ans, err := newCxTestHandlers(store).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterErrorIdentityNotRegistered)
}

func TestLIRNoSCSCFWithUnregisteredServiceIsUnregisteredService(t *testing.T) {
	loadCxTestDict(t)
	ans, err := newCxTestHandlers(noSCSCFStore(ifcXML("", cnf(spt(0, 1, scTermUnreg))))).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterUnregisteredService)
	if findCxAVP(ans, avpServerName, Vendor3GPP) != nil {
		t.Fatal("Server-Name present with DIAMETER_UNREGISTERED_SERVICE")
	}
}

func TestLIROriginatingRequestIsUnregisteredService(t *testing.T) {
	loadCxTestDict(t)
	req := newLIRRequest("tel:+16752012832")
	req.NewAVP(avpOriginatingRequest, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(0)) // ORIGINATING
	ans, err := newCxTestHandlers(noSCSCFStore(ifcXML("", cnf(spt(0, 1, scTermReg))))).LIR(nil, req)
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireExperimentalResult(t, ans, DiameterUnregisteredService)
}

// "If the HSS cannot fulfil the received request ... it shall set
// Result-Code to DIAMETER_UNABLE_TO_COMPLY. No S-CSCF name or S-CSCF
// capabilities shall be present in the response."
func TestLIRUnreadableIFCProfileIsUnableToComply(t *testing.T) {
	loadCxTestDict(t)
	ans, err := newCxTestHandlers(noSCSCFStore(ifcXML("", "<TriggerPoint><ConditionTypeCNF>maybe</ConditionTypeCNF></TriggerPoint>"))).LIR(nil, newLIRRequest("tel:+16752012832"))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	rc := findCxAVP(ans, avp.ResultCode, 0)
	if rc == nil || uint32(rc.Data.(datatype.Unsigned32)) != diam.UnableToComply {
		t.Fatalf("Result-Code = %v, want DIAMETER_UNABLE_TO_COMPLY", rc)
	}
	if findCxAVP(ans, avpServerName, Vendor3GPP) != nil || findCxAVP(ans, avpServerCapabilities, Vendor3GPP) != nil {
		t.Fatal("Server-Name or Server-Capabilities present with DIAMETER_UNABLE_TO_COMPLY")
	}
}
