package rx

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// failingStore makes every UE IP lookup fail with a database error.
type failingStore struct{ aarStore }

func (failingStore) GetServingAPNByUEIP(context.Context, string) (*models.ServingAPN, error) {
	return nil, errors.New("db down")
}

func aarHandlers(store repository.Repository) *Handlers {
	return &Handlers{store: store, log: zap.NewNop(), peers: &countingPeers{}, sessions: map[string]*rxSession{},
		pending: map[txKey]chan *diam.Message{}, async: func(f func()) { f() },
		afterFunc: func(time.Duration, func()) {}, asaTimeout: 50 * time.Millisecond}
}

// answerCodes returns the AAA's Result-Code and Experimental-Result-Code.
func answerCodes(t *testing.T, ans *diam.Message) (result, experimental uint32) {
	t.Helper()
	if a, err := ans.FindAVP(avp.ResultCode, 0); err == nil && a != nil {
		result = uint32(a.Data.(datatype.Unsigned32))
	}
	if a, err := ans.FindAVP(avp.ExperimentalResult, 0); err == nil && a != nil {
		for _, c := range a.Data.(*diam.GroupedAVP).AVP {
			switch c.Code {
			case avp.ExperimentalResultCode:
				experimental = uint32(c.Data.(datatype.Unsigned32))
			case avp.VendorID:
				if uint32(c.Data.(datatype.Unsigned32)) != Vendor3GPP {
					t.Fatalf("Experimental-Result Vendor-Id %v, want 10415", c.Data)
				}
			}
		}
	}
	if a, err := ans.FindAVP(avp.AuthApplicationID, 0); err != nil || a == nil {
		t.Fatal("AAA without Auth-Application-Id (TS 29.214 §5.6.2)")
	}
	return result, experimental
}

func storeWithoutIMSSession() aarStore {
	b := newCaptureBindingStore()
	b.serving = b.serving[:1] // only the internet PDN; the AAR's UE IP is unknown
	return aarStore{b: b}
}

// TS 29.214 §4.4.1: session binding failure → IP-CAN_SESSION_NOT_AVAILABLE,
// and no Rx session is kept.
func TestAARBindingFailureAnswers5065(t *testing.T) {
	h := aarHandlers(storeWithoutIMSSession())
	ans, err := h.AAR(nil, buildAAR(t, "pcscf;1;bindfail", mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows})))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	rc, erc := answerCodes(t, ans)
	if rc != 0 || erc != DiameterIPCANSessionNotAvailable {
		t.Fatalf("Result-Code %d Experimental-Result-Code %d, want Experimental 5065", rc, erc)
	}
	if len(h.sessions) != 0 {
		t.Fatal("Rx session kept after a binding failure")
	}
}

// A lookup error is not a binding failure: base DIAMETER_UNABLE_TO_COMPLY
// (RFC 6733 §7.1.5).
func TestAARLookupErrorAnswersUnableToComply(t *testing.T) {
	h := aarHandlers(failingStore{aarStore{b: newCaptureBindingStore()}})
	ans, err := h.AAR(nil, buildAAR(t, "pcscf;1;dberr"))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	if rc, erc := answerCodes(t, ans); rc != diam.UnableToComply || erc != 0 {
		t.Fatalf("Result-Code %d Experimental-Result-Code %d, want Result-Code 5012", rc, erc)
	}
}

// TS 29.214 §4.4.2: an AAR on an existing Rx session keeps the binding of the
// initial AAR; it is not bound again, so it does not fail when the UE IP
// lookup would.
func TestAARModificationKeepsBinding(t *testing.T) {
	h := aarHandlers(aarStore{b: newCaptureBindingStore()})
	sid := "pcscf;1;modify"
	ans, err := h.AAR(nil, buildAAR(t, sid))
	if err != nil {
		t.Fatalf("initial AAR: %v", err)
	}
	if rc, _ := answerCodes(t, ans); rc != diam.Success {
		t.Fatalf("initial AAR Result-Code %d", rc)
	}
	h.store = storeWithoutIMSSession()
	ans, err = h.AAR(nil, buildAAR(t, sid, mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows})))
	if err != nil {
		t.Fatalf("modification AAR: %v", err)
	}
	if rc, erc := answerCodes(t, ans); rc != diam.Success || erc != 0 {
		t.Fatalf("modification AAR Result-Code %d Experimental %d, want success", rc, erc)
	}
	if got := h.sessions[sid].gxSessionID; got != "smf;1790704676;51;app_gx" {
		t.Fatalf("modification bound to %q, want the initial IMS session", got)
	}
}
