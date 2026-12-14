package cx

import (
	"context"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

// HSS-based P-CSCF restoration (TS 23.380 §5.4.2.1; TS 29.228 §6.1.2.1).
// Only the S6a serving MME is used. An SGSN counts as a node that does not
// support it, and the WLAN path (TS 23.380 §5.6.2.2) is not supported.

const (
	avpSARFlags        = uint32(655) // TS 29.229 §6.3.63
	avpFeatureListID   = uint32(629) // TS 29.229 §6.3.30
	avpFeatureList     = uint32(630) // TS 29.229 §6.3.31
	sarFlagRestoration = uint32(1 << 0)

	// Feature-List-ID 1 (TS 29.229 table 7.1.1): bit 2 IMSRestorationInd and
	// bit 3 P-CSCF-Restoration-mechanism are the Cx features this HSS
	// implements. Bit 0 SiFC is not; nor is bit 1 AliasInd, which the table
	// marks mandatory (HSS-24).
	featureListID1          = uint32(1)
	featureIMSRestoration   = uint32(1 << 2)
	featurePCSCFRestoration = uint32(1 << 3)
)

// cxFeatures is the complete set of Cx features this HSS supports.
var cxFeatures = avputil.Features{featureListID1: featureIMSRestoration | featurePCSCFRestoration}

// PCSCFRestorer is the S6a side of HSS-based P-CSCF restoration.
type PCSCFRestorer interface {
	// PCSCFRestorationSupported reports whether a serving node of the user
	// indicated support in its ULR (TS 23.380 §5.4.2.3).
	PCSCFRestorationSupported(ctx context.Context, imsi string) (bool, error)
	// RequestPCSCFRestoration sends the P-CSCF restoration indication in an
	// IDR to the serving node (TS 29.272 §5.2.2.1.2).
	RequestPCSCFRestoration(imsi string)
}

// WithPCSCFRestorer sets the S6a side of HSS-based P-CSCF restoration.
// Without one, no serving node supports it.
func (h *Handlers) WithPCSCFRestorer(r PCSCFRestorer) { h.restorer = r }

// sarRestoration reports the P-CSCF Restoration Indication, SAR-Flags bit 0
// (TS 29.229 §6.3.63).
func sarRestoration(msg *diam.Message) bool {
	for _, a := range msg.AVP {
		if a.Code != avpSARFlags || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.Unsigned32); ok {
			return uint32(v)&sarFlagRestoration != 0
		}
	}
	return false
}

// restorationSupported is the check of TS 29.228 §6.1.2.1: "whether at least
// one of the serving node(s) for corresponding user support this feature".
func (h *Handlers) restorationSupported(ctx context.Context, imsi string) (bool, error) {
	if h.restorer == nil || imsi == "" {
		return false, nil
	}
	return h.restorer.PCSCFRestorationSupported(ctx, imsi)
}

// withFeatures runs a Cx request handler under TS 29.229 §7.2.1: a request
// whose Supported-Features with the 'M' bit set names a feature this HSS
// does not support gets DIAMETER_ERROR_FEATURE_UNSUPPORTED; every answer
// carries the Supported-Features of cxFeatures.
func (h *Handlers) withFeatures(conn diam.Conn, msg *diam.Message, f avputil.HandlerFunc) (*diam.Message, error) {
	if avputil.UnsupportedFeatures(msg, cxFeatures) {
		h.log.Warn("cx: request requires a feature this HSS does not support (DIAMETER_ERROR_FEATURE_UNSUPPORTED)",
			zap.Uint32("command", msg.Header.CommandCode))
	}
	return avputil.WithFeatures(conn, msg, h.originHost, h.originRealm, cxFeatures, f)
}

// UAR handles a User-Authorization-Request (TS 29.228 §6.1.1).
func (h *Handlers) UAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.uar)
}

// SAR handles a Server-Assignment-Request (TS 29.228 §6.1.2).
func (h *Handlers) SAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.sar)
}

// LIR handles a Location-Info-Request (TS 29.228 §6.1.4).
func (h *Handlers) LIR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.lir)
}

// MAR handles a Multimedia-Auth-Request (TS 29.228 §6.3).
func (h *Handlers) MAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.mar)
}
