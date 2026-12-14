package s13

import (
	"bytes"
	"context"
	"errors"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"go.uber.org/zap"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// dbDownStore fails every lookup the handlers make first, as a database
// outage does.
type dbDownStore struct{ repository.Repository }

var errDBDown = errors.New("database down")

func (dbDownStore) GetSubscriberByIMSI(context.Context, string) (*models.Subscriber, error) {
	return nil, errDBDown
}
func (dbDownStore) GetSubscriberByMSISDN(context.Context, string) (*models.Subscriber, error) {
	return nil, errDBDown
}
func (dbDownStore) GetIMSSubscriberByMSISDN(context.Context, string) (*models.IMSSubscriber, error) {
	return nil, errDBDown
}
func (dbDownStore) GetIMSSubscriberByIMSI(context.Context, string) (*models.IMSSubscriber, error) {
	return nil, errDBDown
}
func (dbDownStore) GetAUCByIMSI(context.Context, string) (*models.AUC, error) { return nil, errDBDown }
func (dbDownStore) ListEIR(context.Context, *[]models.EIR) error              { return errDBDown }

// requireBaseUnableToComply checks DIAMETER_UNABLE_TO_COMPLY (5012), a base
// code (RFC 6733 §7.1.5), is in Result-Code and there is no
// Experimental-Result: the interface spec puts base codes in Result-Code.
func requireBaseUnableToComply(t *testing.T, ans *diam.Message) {
	t.Helper()
	if ans == nil {
		t.Fatal("no answer")
	}
	if a, _ := ans.FindAVP(avp.ExperimentalResult, 0); a != nil {
		t.Fatalf("Experimental-Result present: %v", a.Data)
	}
	rc, _ := ans.FindAVP(avp.ResultCode, 0)
	if rc == nil || uint32(rc.Data.(datatype.Unsigned32)) != diam.UnableToComply {
		t.Fatalf("Result-Code = %v, want DIAMETER_UNABLE_TO_COMPLY", rc)
	}
}

// TS 29.272 table 6.2.2/1 (ECA): base errors in Result-Code.
func TestS13DatabaseErrorIsUnableToComplyInResultCode(t *testing.T) {
	if err := LoadDict(); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.HSS.OriginHost = "hss.example.net"
	cfg.HSS.OriginRealm = "example.net"
	h := NewHandlers(cfg, dbDownStore{}, zap.NewNop())
	req := diam.NewRequest(324, AppIDS13, dict.Default)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("mme;ecr;1"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.example.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("001010000000001"))
	b, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	ans, _ := h.ECR(nil, m)
	requireBaseUnableToComply(t, ans)
}
