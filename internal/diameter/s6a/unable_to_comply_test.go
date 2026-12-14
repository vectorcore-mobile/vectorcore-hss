package s6a

import (
	"context"
	"errors"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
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

// TS 29.272 tables 5.2.1.1.1/2: "The Result-Code AVP shall be used to
// indicate success / errors as defined in the Diameter base protocol".
func TestS6aDatabaseErrorIsUnableToComplyInResultCode(t *testing.T) {
	h := newS6aTestHandlers(&mmeWriteFails{restorationULRStore()})
	ans, _ := h.ULR(nil, decodeMessageForTest(t, buildSMSAwareULR(t, restorationIMSI, "", false)))
	requireBaseUnableToComply(t, decodeMessageForTest(t, ans))
}

// HSS-28: a failed subscriber lookup is not "not any type of subscription
// for the IMSI" (TS 29.272 §5.2.1.1.3), so not DIAMETER_ERROR_USER_UNKNOWN.
func TestS6aULRLookupErrorIsUnableToComply(t *testing.T) {
	h := newS6aTestHandlers(dbDownStore{})
	ans, _ := h.ULR(nil, decodeMessageForTest(t, buildSMSAwareULR(t, restorationIMSI, "", false)))
	requireBaseUnableToComply(t, decodeMessageForTest(t, ans))
}

// mmeWriteFails cannot store the serving MME.
type mmeWriteFails struct{ *s6aTestStore }

func (*mmeWriteFails) UpdateServingMME(context.Context, string, *repository.ServingMMEUpdate) error {
	return errDBDown
}

// TS 29.272 §7.4.3.2 and §7.4.3.4.
func TestS6aErrorCodeValues(t *testing.T) {
	if avputil.DiameterErrorUnknownEPSSubscription != 5420 {
		t.Fatalf("DIAMETER_ERROR_UNKNOWN_EPS_SUBSCRIPTION = %d, want 5420", avputil.DiameterErrorUnknownEPSSubscription)
	}
	if avputil.DiameterErrorRoamingNotAllowed != 5004 {
		t.Fatalf("DIAMETER_ERROR_ROAMING_NOT_ALLOWED = %d, want 5004", avputil.DiameterErrorRoamingNotAllowed)
	}
}
