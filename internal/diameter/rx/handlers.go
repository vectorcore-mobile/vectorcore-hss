package rx

import (
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// PeerLookup lets Rx find active Gx peer connections to send RAR.
type PeerLookup interface {
	GetConn(originHost string) (diam.Conn, bool)
}

type Handlers struct {
	store       repository.Repository
	log         *zap.Logger
	originHost  string
	originRealm string
	peers       PeerLookup
	tftHandling string

	mu       sync.Mutex
	sessions map[string]*rxSession // Rx session-id → rxSession

	pendingMu  sync.Mutex
	pending    map[txKey]chan *diam.Message // ASRs awaiting the ASA
	async      func(func())                 // runs ASRs in the background; tests run them inline
	afterFunc  func(time.Duration, func())  // schedules dropping an aborted session
	asaTimeout time.Duration
	abortGrace time.Duration
}

// buildRxAnswer constructs an Rx AAA/STA frame matching the PyHSS AVP layout:
// Session-Id, Auth-Application-Id, Origin-Host, Origin-Realm, Supported-Features, Result-Code.
// This is the correct structure for Rx per 3GPP TS 29.214 — uses Auth-Application-Id,
// NOT Auth-Session-State (which belongs to S6a/Cx).
func buildRxAnswer(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string) *diam.Message {
	return buildRxResultAnswer(req, sessionID, originHost, originRealm, diam.Success)
}

// buildRxResultAnswer is buildRxAnswer with a base Result-Code (RFC 6733 §7.1).
func buildRxResultAnswer(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string, resultCode uint32) *diam.Message {
	ans := rxAnswerHeader(req, sessionID, originHost, originRealm)
	ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(resultCode))
	return ans
}

// buildRxExperimentalAnswer is buildRxAnswer with an Rx Experimental-Result
// (TS 29.214 §5.5, Vendor-Id 10415) instead of Result-Code.
func buildRxExperimentalAnswer(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string, code uint32) *diam.Message {
	ans := rxAnswerHeader(req, sessionID, originHost, originRealm)
	ans.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(code)),
	}})
	return ans
}

func rxAnswerHeader(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string) *diam.Message {
	ans := diam.NewMessage(req.Header.CommandCode, req.Header.CommandFlags&^diam.RequestFlag, AppIDRx, req.Header.HopByHopID, req.Header.EndToEndID, req.Dictionary())
	ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, sessionID))
	ans.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDRx))
	ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(originHost))
	ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(originRealm))
	ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
	}})
	return ans
}

func NewHandlers(cfg *config.Config, store repository.Repository, log *zap.Logger, peers PeerLookup) *Handlers {
	return &Handlers{
		store:       store,
		log:         log,
		originHost:  cfg.HSS.OriginHost,
		originRealm: cfg.HSS.OriginRealm,
		peers:       peers,
		tftHandling: cfg.PCRF.TFTHandling,
		sessions:    make(map[string]*rxSession),
		pending:     make(map[txKey]chan *diam.Message),
		async:       func(f func()) { go f() },
		afterFunc:   func(d time.Duration, f func()) { time.AfterFunc(d, f) },
		asaTimeout:  asaTimeout,
		abortGrace:  abortGrace,
	}
}

func (h *Handlers) applyTFTHandling(tft string) (string, bool) {
	return gx.ApplyTFTHandling(tft, h.tftHandling)
}

// unableToComply answers a request that cannot be read with Result-Code
// DIAMETER_UNABLE_TO_COMPLY (5012): a base code, "returned when a request is
// rejected for unspecified reasons" (RFC 6733 §7.1.5), so in Result-Code; TS
// 29.214 §5.5 puts only Rx values in Experimental-Result. The answer keeps
// the AAA/STA grammar (TS 29.214 §5.6.2, §5.6.6) and echoes the request's
// Session-Id (RFC 6733 §6.2: "If the Session-Id is present in the request,
// it MUST be included in the answer").
func unableToComply(req *diam.Message, originHost, originRealm string) *diam.Message {
	return buildRxResultAnswer(req, requestSessionID(req), originHost, originRealm, diam.UnableToComply)
}

// requestSessionID returns the Session-Id of req, or "" when it has none.
func requestSessionID(req *diam.Message) datatype.UTF8String {
	if a, err := req.FindAVP(avp.SessionID, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.UTF8String); ok {
			return v
		}
	}
	return ""
}
