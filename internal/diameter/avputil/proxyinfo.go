package avputil

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
)

// AddProxyInfo copies the request's Proxy-Info AVPs into its answer (HSS-32).
// RFC 6733 §6.2, for every answer to a request processed locally: "Any
// Proxy-Info AVPs in the request MUST be added to the answer message, in the
// same order they were present in the request." An answer that already has
// Proxy-Info is left as it is, so the AVPs are never added twice.
func AddProxyInfo(req, ans *diam.Message) {
	for _, a := range ans.AVP {
		if a.Code == avp.ProxyInfo && a.VendorID == 0 {
			return
		}
	}
	for _, a := range req.AVP {
		if a.Code == avp.ProxyInfo && a.VendorID == 0 {
			ans.AddAVP(a)
		}
	}
}
