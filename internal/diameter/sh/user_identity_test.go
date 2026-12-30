package sh

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// TS 29.329 §6.1.1, §6.1.3, §6.1.5: "{ User-Identity }" is required. Without
// it: RFC 6733 §7.1.5 DIAMETER_MISSING_AVP (5005) with an example of the AVP,
// Vendor-Id included, in Failed-AVP; not DIAMETER_ERROR_USER_UNKNOWN.
func TestMissingUserIdentity(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	for name, ans := range map[string]*diam.Message{
		"UDR": udr(t, h, withoutAVP(repoUDR(testSI), avpUserIdentity)),
		"PUR": pur(t, h, withoutAVP(buildPUR(testTelPlus, shData(testSI, "0", testServiceData)), avpUserIdentity)),
		"SNR": snr(t, h, withoutAVP(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), avpUserIdentity)),
	} {
		t.Run(name, func(t *testing.T) {
			ans := wire(t, ans)
			requireResultCode(t, ans, diam.MissingAVP)
			f := failedAVPs(t, ans)
			if len(f) != 1 || f[0].Code != avpUserIdentity || f[0].VendorID != Vendor3GPP {
				t.Fatalf("Failed-AVP = %v, want one User-Identity", f)
			}
		})
	}
}

// A User-Identity that is present but holds no identity the HSS reads is not
// a missing AVP: TS 29.328 §6.1.1.1, §6.1.2.1, §6.1.3.1 step 2,
// DIAMETER_ERROR_USER_UNKNOWN.
func TestUserIdentityWithoutKnownIdentity(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	empty := func(req *diam.Message) *diam.Message {
		req = withoutAVP(req, avpUserIdentity)
		// External-Identifier (TS 29.336, code 3111).
		req.AddAVP(diam.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(3111, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("user@example.org")),
		}}))
		return req
	}
	requireExperimentalResultCode(t, udr(t, h, empty(repoUDR(testSI))), DiameterErrorUserUnknown)
	requireExperimentalResultCode(t, pur(t, h, empty(buildPUR(testTelPlus, shData(testSI, "0", testServiceData)))), DiameterErrorUserUnknown)
	requireExperimentalResultCode(t, snr(t, h, empty(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI))), DiameterErrorUserUnknown)
}
