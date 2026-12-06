package cx

import (
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/basedict"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// cxStore is a repository fake holding a single IMS subscriber.
type cxStore struct {
	repository.Repository
	sub *models.IMSSubscriber
}

func (s *cxStore) GetIMSSubscriberByMSISDN(_ context.Context, msisdn string) (*models.IMSSubscriber, error) {
	if s.sub != nil && s.sub.MSISDN == msisdn {
		return s.sub, nil
	}
	return nil, repository.ErrNotFound
}

func (s *cxStore) GetIMSSubscriberByIMSI(_ context.Context, imsi string) (*models.IMSSubscriber, error) {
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
