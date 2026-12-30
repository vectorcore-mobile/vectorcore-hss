package gx

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

const (
	networkRequestSupported = datatype.Enumerated(1) // TS 29.212 §5.3.24

	// Bearer-Control-Mode (TS 29.212 §5.3.23).
	bearerControlModeUEOnly = datatype.Enumerated(0)
	bearerControlModeUENW   = datatype.Enumerated(2)
)

// bearerControlMode returns the Bearer-Control-Mode for the answer to a CCR-I
// or CCR-U, nil if the PCEF gave no Network-Request-Support. TS 29.212
// §4.5.10 (for 3GPP-EPS by §B.3.5): "at IP-CAN session establishment, if the
// PCEF provided the Network-Request-Support AVP, the selected bearer control
// mode shall be provided within the Bearer-Control-Mode AVP to the PCEF", and
// at modification "if the selected bearer control mode has changed". The mode
// follows from the AVP alone, so an answer to each one is always up to date.
//
// This PCRF installs its rules itself (Rx), so it selects UE_NW, "both the UE
// and PCEF may request any resource establishment", where that is supported.
// Without support only the UE can: UE_ONLY.
func bearerControlMode(ccr *diam.Message) *diam.AVP {
	a, err := ccr.FindAVP(avpNetworkRequestSupport, Vendor3GPP)
	if err != nil || a == nil {
		return nil
	}
	mode := bearerControlModeUEOnly
	if v, ok := a.Data.(datatype.Enumerated); ok && v == networkRequestSupported {
		mode = bearerControlModeUENW
	}
	return diam.NewAVP(avpBearerControlMode, avp.Mbit|avp.Vbit, Vendor3GPP, mode)
}
