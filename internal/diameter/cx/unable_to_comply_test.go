package cx

import (
	"errors"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// DIAMETER_UNABLE_TO_COMPLY (5012) is a base code (RFC 6733 §7.1.5) and goes
// in Result-Code. In Experimental-Result with vendor 10415 the same number is
// DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED (TS 29.229 §6.2.2.12).
func requireUnableToComply(t *testing.T, ans *diam.Message) {
	t.Helper()
	if er := findCxAVP(ans, avp.ExperimentalResult, 0); er != nil {
		t.Fatalf("Experimental-Result present: %v", er.Data)
	}
	rc := findCxAVP(ans, avp.ResultCode, 0)
	if rc == nil {
		t.Fatal("missing Result-Code")
	}
	if got := uint32(rc.Data.(datatype.Unsigned32)); got != diam.UnableToComply {
		t.Fatalf("Result-Code = %d, want %d", got, diam.UnableToComply)
	}
	// TS 29.229 §6.1: every Cx answer carries Vendor-Specific-Application-Id.
	if findCxAVP(ans, avp.VendorSpecificApplicationID, 0) == nil {
		t.Fatal("missing Vendor-Specific-Application-Id")
	}
}

func TestCxDatabaseErrorIsUnableToComplyInResultCode(t *testing.T) {
	loadCxTestDict(t)
	h := newCxTestHandlers(&cxStore{err: errors.New("database down")})

	t.Run("LIR", func(t *testing.T) {
		ans, _ := h.LIR(nil, newLIRRequest("tel:+16752012832"))
		requireUnableToComply(t, ans)
	})
	t.Run("UAR", func(t *testing.T) {
		req := diam.NewRequest(300, AppIDCx, dict.Default) // UAR, TS 29.229 §6.1.1
		req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("icscf;uar;1"))
		req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
		req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("icscf.example.net"))
		req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
		req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
		req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("311435000070570@ims.mnc435.mcc311.3gppnetwork.org"))
		req.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("sip:+16752012832@ims.mnc435.mcc311.3gppnetwork.org"))
		req.NewAVP(avpVisitedNetworkIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("ims.mnc435.mcc311.3gppnetwork.org"))
		ans, _ := h.UAR(nil, req)
		requireUnableToComply(t, ans)
	})
	t.Run("SAR", func(t *testing.T) {
		req := diam.NewRequest(301, AppIDCx, dict.Default) // SAR, TS 29.229 §6.1.3
		req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("scscf;sar;1"))
		req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
		req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("scscf.example.net"))
		req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
		req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
		req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("311435000070570@ims.mnc435.mcc311.3gppnetwork.org"))
		req.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("sip:+16752012832@ims.mnc435.mcc311.3gppnetwork.org"))
		req.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("sip:scscf.example.net"))
		req.NewAVP(avpServerAssignmentType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(SATUnregisteredUser))
		ans, _ := h.SAR(nil, req)
		requireUnableToComply(t, ans)
	})
}
