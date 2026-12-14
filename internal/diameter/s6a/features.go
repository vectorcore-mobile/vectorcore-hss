package s6a

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

// s6aFeatures is the complete set of S6a/S6d features this HSS supports
// (TS 29.272 table 7.3.10/2): Feature-List-ID 2 bit 0 SMS in MME and bit 16
// P-CSCF Restoration. No feature of Feature-List-ID 1 (table 7.3.10/1) is
// advertised. ODB, Non-IP PDN Type APNs and NR/Unlicensed Spectrum as
// Secondary RAT data are sent without the per-MME check their table rows ask
// for, so they are not claimed (HSS-25).
var s6aFeatures = avputil.Features{
	FeatureListIDSMSInMME: FeatureBitSMSInMME | FeatureBitPCSCFRestoration,
}

// withFeatures runs an S6a request handler under TS 29.272 §7.1.9, which
// applies TS 29.229 §7.2.1: "Setting the M-bit of the Supported-Features AVP
// in the ULR command will mean that, if any of the features is not
// supported, the HSS will reject the ULR command" (NOTE 2), with
// DIAMETER_ERROR_FEATURE_UNSUPPORTED; every answer carries the
// Supported-Features of s6aFeatures.
func (h *Handlers) withFeatures(conn diam.Conn, msg *diam.Message, f avputil.HandlerFunc) (*diam.Message, error) {
	if avputil.UnsupportedFeatures(msg, s6aFeatures) {
		h.log.Warn("s6a: request requires a feature this HSS does not support (DIAMETER_ERROR_FEATURE_UNSUPPORTED)",
			zap.Uint32("command", msg.Header.CommandCode))
	}
	return avputil.WithFeatures(conn, msg, h.originHost, h.originRealm, s6aFeatures, f)
}

// ULR handles an Update-Location-Request (TS 29.272 §5.2.1.1).
func (h *Handlers) ULR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.ulr)
}

// AIR handles an Authentication-Information-Request (TS 29.272 §5.2.3.1).
func (h *Handlers) AIR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.air)
}

// PUR handles a Purge-UE-Request (TS 29.272 §5.2.1.3).
func (h *Handlers) PUR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.pur)
}

// NOR handles a Notify-Request (TS 29.272 §5.2.5.1).
func (h *Handlers) NOR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.nor)
}
