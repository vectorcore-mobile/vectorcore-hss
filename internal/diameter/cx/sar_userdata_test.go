package cx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// TS 29.228 table 6.1.2.2: User-Data for NO_ASSIGNMENT, REGISTRATION,
// RE_REGISTRATION and UNREGISTERED_USER, for no other type, and (§6.1.2.1) not
// for a P-CSCF restoration.
func TestSAAUserData(t *testing.T) {
	for _, c := range []struct {
		name        string
		sat         int
		restoration bool
		want        bool
	}{
		{"NO_ASSIGNMENT", SATNoAssignment, false, true},
		{"REGISTRATION", SATRegistration, false, true},
		{"RE_REGISTRATION", SATReRegistration, false, true},
		{"UNREGISTERED_USER", SATUnregisteredUser, false, true},
		{"UNREGISTERED_USER, P-CSCF restoration", SATUnregisteredUser, true, false},
		{"TIMEOUT_DEREGISTRATION", SATTimeoutDeregistration, false, false},
		{"USER_DEREGISTRATION", SATUserDeregistration, false, false},
		{"TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME", SATTimeoutDeregistrationStoreServerName, false, false},
		{"USER_DEREGISTRATION_STORE_SERVER_NAME", SATUserDeregistrationStoreServerName, false, false},
		{"ADMINISTRATIVE_DEREGISTRATION", SATAdministrativeDeregistration, false, false},
		{"ADMINISTRATIVE_DEREGISTRATION, P-CSCF restoration", SATAdministrativeDeregistration, true, false},
		{"AUTHENTICATION_FAILURE", SATAuthenticationFailure, false, false},
		{"AUTHENTICATION_TIMEOUT", SATAuthenticationTimeout, false, false},
		{"DEREGISTRATION_TOO_MUCH_DATA", SATDeregistrationTooMuchData, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, _, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
			var req *diam.Message
			if c.restoration {
				h.WithPCSCFRestorer(&fakeRestorer{supported: true})
				req = newRestorationSAR(scscfA, c.sat)
			} else {
				req = newSARRequest(scscfA, c.sat)
			}
			ans, err := h.SAR(nil, req)
			if err != nil {
				t.Fatal(err)
			}
			requireResultCodeSuccess(t, ans)
			if got := findCxAVP(ans, avpUserData, Vendor3GPP) != nil; got != c.want {
				t.Errorf("User-Data present: %v, want %v", got, c.want)
			}
		})
	}
}
