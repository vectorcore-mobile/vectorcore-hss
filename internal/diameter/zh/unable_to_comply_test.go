package zh

import (
	"context"
	"errors"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"go.uber.org/zap"
	"sync"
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

var (
	dictOnce sync.Once
	dictErr  error
)

func newZhTest(t *testing.T, store repository.Repository) *Handlers {
	t.Helper()
	dictOnce.Do(func() { dictErr = LoadDict() })
	if dictErr != nil {
		t.Fatal(dictErr)
	}
	cfg := &config.Config{}
	cfg.HSS.OriginHost = "hss.example.net"
	cfg.HSS.OriginRealm = "example.net"
	return NewHandlers(cfg, store, zap.NewNop())
}

func newZhMAR(impi string) *diam.Message {
	req := diam.NewRequest(303, AppIDZh, dict.Default)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("bsf;mar;1"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("bsf.example.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(impi))
	return req
}

// TS 29.109 §4.2 step 2: "Exceptions to the cases specified here shall be
// treated by HSS as error situations. The Result-Code shall be set to
// DIAMETER_UNABLE_TO_COMPLY".
func TestZhDatabaseErrorIsUnableToComplyInResultCode(t *testing.T) {
	h := newZhTest(t, dbDownStore{})
	ans, _ := h.MAR(nil, newZhMAR("001010000000001@ims.example.net"))
	requireBaseUnableToComply(t, ans)
}

type unknownStore struct{ repository.Repository }

func (unknownStore) GetAUCByIMSI(context.Context, string) (*models.AUC, error) {
	return nil, repository.ErrNotFound
}

// TS 29.109 §4.2 step 2: "If the User-Name (IMPI) ... is totally unknown to
// the HSS, the error situation 5401 is raised" (DIAMETER_ERROR_IDENTITY_UNKNOWN,
// §6.2.2.1), in Experimental-Result.
func TestZhUnknownIdentity(t *testing.T) {
	h := newZhTest(t, unknownStore{})
	ans, _ := h.MAR(nil, newZhMAR("001010000000001@ims.example.net"))
	code, _ := ans.FindAVP(avp.ExperimentalResultCode, 0)
	if code == nil || uint32(code.Data.(datatype.Unsigned32)) != 5401 {
		t.Fatalf("Experimental-Result-Code = %v, want 5401", code)
	}
}
