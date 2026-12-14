package sh

import (
	"context"
	"errors"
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

// TS 29.329 §6.2: the codes defined there go in Experimental-Result; base
// codes in Result-Code (RFC 6733 §7.1).
func TestShDatabaseErrorIsUnableToComplyInResultCode(t *testing.T) {
	h := newShTestHandlers(dbDownStore{})
	ans, _ := h.UDR(nil, buildUDRByPublicIdentity("sip:+15550000001@ims.example.net", DataReferenceIMSUserState))
	requireBaseUnableToComply(t, ans)
}
