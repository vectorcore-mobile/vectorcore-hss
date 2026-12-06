package cx

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"go.uber.org/zap"
)

// PeerLookup lets Cx send RTR to registered S-CSCFs.
type PeerLookup interface {
	GetConn(originHost string) (diam.Conn, bool)
}

type Handlers struct {
	store       repository.Repository
	log         *zap.Logger
	originHost  string
	originRealm string
	mcc         string
	mnc         string
	peers       PeerLookup
	scscfPool   []string      // S-CSCF URIs to steer users to (Server-Capabilities, TS 29.228 §6.7)
	scscfRR     atomic.Uint64 // round-robin counter for pool selection

	async    func(func())  // runs background RTR/PPR work; tests run it inline
	restorer PCSCFRestorer // S6a side of HSS-based P-CSCF restoration; nil: unsupported

	pendingMu sync.Mutex
	pending   map[txKey]chan *diam.Message // HSS-initiated requests awaiting an answer
	pub       geored.TypedPublisher
}

// encodePLMN encodes MCC/MNC strings into the 3-byte BCD PLMN format used by 3GPP.
// e.g. MCC="311", MNC="435" → [0x13, 0xF1, 0x54]
func encodePLMN(mcc, mnc string) []byte {
	// Pad MNC to 3 digits if needed
	if len(mnc) == 2 {
		mnc = mnc + "F"
	}
	digits := mcc + mnc // 6 hex digits
	if len(digits) < 6 {
		return []byte{0x00, 0xF1, 0x10} // safe fallback
	}
	nibble := func(c byte) byte {
		if c >= '0' && c <= '9' {
			return c - '0'
		}
		return 0xF
	}
	b0 := (nibble(digits[1]) << 4) | nibble(digits[0]) // MCC digit 2 | MCC digit 1
	b1 := (nibble(digits[5]) << 4) | nibble(digits[2]) // MNC digit 3 | MCC digit 3
	b2 := (nibble(digits[4]) << 4) | nibble(digits[3]) // MNC digit 2 | MNC digit 1
	return []byte{b0, b1, b2}
}

// normalizeIMSI extracts a bare IMSI from a Cx private identity.
// "311435000070570@ims.mnc435.mcc311.3gppnetwork.org" → "311435000070570"
// "311435000070570" → "311435000070570"
func normalizeIMSI(privateID string) string {
	if at := strings.IndexByte(privateID, '@'); at > 0 {
		return privateID[:at]
	}
	return privateID
}

// normalizeMSISDN extracts a bare MSISDN from a Cx public identity.
// "sip:13135551234@ims.mnc435.mcc311.3gppnetwork.org" → "13135551234"
// "sip:+13135551234@ims.mnc435.mcc311.3gppnetwork.org;user=phone" → "13135551234"
// "tel:+13135551234;phone-context=ims.mnc435.mcc311.3gppnetwork.org" → "13135551234"
// "13135551234" → "13135551234"
//
// The "+" of a global tel/SIP number (RFC 3966) is URI syntax, not part of the
// MSISDN, which is stored as digits only (TS 23.003 §3.3, TBCD in TS 29.329
// §6.3.2).
func normalizeMSISDN(publicID string) string {
	s := strings.TrimPrefix(publicID, "sip:")
	s = strings.TrimPrefix(s, "tel:")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	if semi := strings.IndexByte(s, ';'); semi >= 0 {
		s = s[:semi]
	}
	return strings.TrimPrefix(s, "+")
}

// imsIMSDomain formats the IMS home domain for this PLMN.
func imsIMSDomain(mcc, mnc string) string {
	return fmt.Sprintf("ims.mnc%s.mcc%s.3gppnetwork.org", ims.NormalizeMNC(mnc), mcc)
}

// buildCxAnswer builds a bare Cx answer frame matching the PyHSS AVP layout:
// Session-Id, Origin-Host, Origin-Realm, Auth-Session-State, Vendor-Specific-Application-Id.
// Callers must add their application-specific AVPs and then append Result-Code or
// Experimental-Result last.
func buildCxAnswer(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string) *diam.Message {
	ans := diam.NewMessage(req.Header.CommandCode, req.Header.CommandFlags&^diam.RequestFlag, AppIDCx, req.Header.HopByHopID, req.Header.EndToEndID, req.Dictionary())
	ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, sessionID))
	ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(originHost))
	ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(originRealm))
	ans.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1)) // NO_STATE_MAINTAINED
	ans.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDCx)),
	}})
	return ans
}

// unableToComply builds a Cx answer with Result-Code DIAMETER_UNABLE_TO_COMPLY
// (5012). It is a base protocol code (RFC 6733 §7.1.5), so it goes in
// Result-Code: TS 29.229 §6.2 puts only its own codes in Experimental-Result,
// where 5012 is DIAMETER_ERROR_SERVING_NODE_FEATURE_UNSUPPORTED (§6.2.2.12).
func (h *Handlers) unableToComply(req *diam.Message, sessionID datatype.UTF8String) *diam.Message {
	ans := buildCxAnswer(req, sessionID, h.originHost, h.originRealm)
	ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.UnableToComply))
	return ans
}

// serverCapabilities builds the Server-Capabilities AVP sent when the I-CSCF
// selects an S-CSCF (UAR first registration, TS 29.228 §6.1.1.1 step 6; LIR
// DIAMETER_UNREGISTERED_SERVICE, §6.1.4.1 step 3, which "shall send the same
// server capability set").
//
// With scscf_pool configured, the user is steered to those S-CSCFs: TS 29.228
// §6.7, "the HSS shall include Server-Name AVPs in the Server-Capabilities
// AVP and should not include Mandatory-Capability AVPs or Optional-Capability
// AVPs" (TS 29.229 §6.3.4: *[Server-Name]). How to choose among them is left
// to the operator; the list is rotated on each answer so that the first
// entry, which I-CSCFs try first, is spread round-robin and the others are
// backups. Without a pool the set is empty: any S-CSCF.
func (h *Handlers) serverCapabilities() *diam.AVP {
	var names []*diam.AVP
	if n := len(h.scscfPool); n > 0 {
		start := (h.scscfRR.Add(1) - 1) % uint64(n)
		for i := 0; i < n; i++ {
			uri := h.scscfPool[(start+uint64(i))%uint64(n)]
			names = append(names, diam.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(uri)))
		}
	}
	return diam.NewAVP(avpServerCapabilities, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: names})
}

func NewHandlers(cfg *config.Config, store repository.Repository, log *zap.Logger, peers PeerLookup) *Handlers {
	return &Handlers{
		store:       store,
		log:         log,
		originHost:  cfg.HSS.OriginHost,
		originRealm: cfg.HSS.OriginRealm,
		mcc:         cfg.HSS.MCC,
		mnc:         cfg.HSS.MNC,
		peers:       peers,
		scscfPool:   cfg.HSS.SCSCFPool,
		pub:         geored.NoopTypedPublisher{},
		pending:     make(map[txKey]chan *diam.Message),
		async:       func(f func()) { go f() },
	}
}

// WithGeored attaches a GeoRed publisher to the Cx handler.
func (h *Handlers) WithGeored(pub geored.TypedPublisher) *Handlers {
	h.pub = pub
	return h
}
