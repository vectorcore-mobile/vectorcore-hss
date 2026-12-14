package cx

import (
	"bytes"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// IMS Restoration Procedures (TS 23.380 §4; TS 29.228 §6.1.1.1, §6.1.2.1,
// §6.1.4.1, §6.3.1, §8.1): the S-CSCF reassignment pending flag and S-CSCF
// Restoration Information.

const (
	avpPath           = uint32(640)
	avpContact        = uint32(641)
	avpRestorationInf = uint32(649)
)

// wire encodes m and decodes it with the dictionaries, as a peer would.
func wire(t *testing.T, m *diam.Message) *diam.Message {
	t.Helper()
	b, err := m.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	out, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

// restorationInfo is an SCSCF-Restoration-Info (TS 29.229 §6.3.46) for the
// test Private Identity with one registration at contact.
func restorationInfo(contact string) *diam.AVP {
	return diam.NewAVP(avpSCSCFRestorationInfo, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(privateID)),
		diam.NewAVP(avpRestorationInf, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpPath, avp.Vbit, Vendor3GPP, datatype.OctetString("<sip:pcscf.example.net;lr>")),
			diam.NewAVP(avpContact, avp.Vbit, Vendor3GPP, datatype.OctetString(contact)),
		}}),
		diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String("Digest-AKAv1-MD5")),
	}})
}

// imsRestorationFeature is Supported-Features list 1 bit 2,
// IMSRestorationInd (TS 29.229 table 7.1.1), 'M' bit set.
func imsRestorationFeature() *diam.AVP {
	return diam.NewAVP(avp.SupportedFeatures, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avpFeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avpFeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1<<2)),
	}})
}

// sarWith is a SAR of type sat from serverName, an S-CSCF supporting
// IMSRestorationInd, through the wire, with extra AVPs.
func sarWith(t *testing.T, serverName string, sat int, extra ...*diam.AVP) *diam.Message {
	t.Helper()
	return sarFrom(t, serverName, sat, append([]*diam.AVP{imsRestorationFeature()}, extra...)...)
}

// sarFrom is a SAR of type sat from serverName, through the wire, with
// extra AVPs only.
func sarFrom(t *testing.T, serverName string, sat int, extra ...*diam.AVP) *diam.Message {
	t.Helper()
	req := newSARRequest(serverName, sat)
	for _, a := range extra {
		req.AddAVP(a)
	}
	return wire(t, req)
}

func runSAR(t *testing.T, h *Handlers, req *diam.Message) *diam.Message {
	t.Helper()
	ans, err := h.SAR(nil, req)
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	return wire(t, ans)
}

// answerContact returns the Contact of the SCSCF-Restoration-Info in ans, or
// "" when there is none.
func answerContact(t *testing.T, ans *diam.Message) string {
	t.Helper()
	info := findCxAVP(ans, avpSCSCFRestorationInfo, Vendor3GPP)
	if info == nil {
		return ""
	}
	for _, a := range info.Data.(*diam.GroupedAVP).AVP {
		if a.Code != avpRestorationInf {
			continue
		}
		for _, b := range a.Data.(*diam.GroupedAVP).AVP {
			if b.Code == avpContact {
				return string(b.Data.(datatype.OctetString))
			}
		}
	}
	t.Fatalf("SCSCF-Restoration-Info without Restoration-Info/Contact: %v", info)
	return ""
}

func requireReassignPending(t *testing.T, sub *models.IMSSubscriber, want bool) {
	t.Helper()
	if reassignPending(sub) != want {
		t.Fatalf("reassignment pending flag = %v, want %v", reassignPending(sub), want)
	}
}

func lirWithCapabilities(t *testing.T) *diam.Message {
	t.Helper()
	req := newLIRRequest("tel:+" + sarMSISD)
	req.NewAVP(avpUserAuthorizationType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(UATRegistrationAndCapabilities))
	return wire(t, req)
}

// TS 29.228 §6.1.4.1 step 2a (HSS-21), then TS 23.380 §4.3.3: the LIR
// answers capabilities, no name, and sets the flag; the new S-CSCF's SAR
// UNREGISTERED_USER then overwrites the name and resets the flag. With no
// restoration information stored, TS 23.380 §4.3.2/§4.5.2: profile,
// Unregistered, DIAMETER_SUCCESS.
func TestLIRCapabilitiesLetsNewSCSCFTakeOver(t *testing.T) {
	h, store, pub := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))

	lia, err := h.LIR(nil, lirWithCapabilities(t))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	lia = wire(t, lia)
	requireResultCodeSuccess(t, lia)
	if a := findCxAVP(lia, avpServerName, Vendor3GPP); a != nil {
		t.Fatalf("LIA Server-Name %v, want none", a.Data)
	}
	if findCxAVP(lia, avpServerCapabilities, Vendor3GPP) == nil {
		t.Fatal("LIA without Server-Capabilities")
	}
	requireReassignPending(t, store.sub, true)
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
	if n := len(pub.got); n != 1 || pub.got[0].ReassignPending == nil || !*pub.got[0].ReassignPending {
		t.Fatalf("GeoRed payload = %+v, want the flag set", pub.got)
	}

	saa := runSAR(t, h, sarWith(t, scscfB, SATUnregisteredUser))
	requireResultCodeSuccess(t, saa)
	if findCxAVP(saa, avpUserData, Vendor3GPP) == nil {
		t.Fatal("SAA without User-Data")
	}
	requireState(t, store, scscfB, models.IMSRegStateUnregistered)
	requireReassignPending(t, store.sub, false)
}

// Without a LIR or UAR for capabilities, a SAR from another S-CSCF is still
// refused (§8.1.2, fix A).
func TestSARFromOtherSCSCFWithoutFlagStillRefused(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	saa := runSAR(t, h, sarWith(t, scscfB, SATRegistration))
	requireExperimentalResult(t, saa, DiameterErrorIdentityAlreadyRegistered)
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
}

// The flag is kept only while an S-CSCF name is stored (storeSCSCF).
func TestLIRCapabilitiesWithoutSCSCFSetsNoFlag(t *testing.T) {
	h, store, _ := newSARTest(t, nil, nil)
	lia, err := h.LIR(nil, lirWithCapabilities(t))
	if err != nil {
		t.Fatalf("LIR failed: %v", err)
	}
	requireResultCodeSuccess(t, wire(t, lia))
	requireReassignPending(t, store.sub, false)
	if store.updates != 0 {
		t.Fatalf("%d updates, want none", store.updates)
	}
}

// TS 29.228 §6.1.1.1 step 5: "If an S-CSCF is already assigned in the HSS and
// IMS Restoration Procedures are supported in the HSS, the HSS shall set the
// S-CSCF reassignment pending flag". Not for an IMS Emergency Registration.
// §6.3.1 step 5: the MAR from the new S-CSCF resets it.
func TestUARCapabilitiesSetsFlag(t *testing.T) {
	for _, tc := range []struct {
		name      string
		emergency bool
		want      bool
	}{
		{"registration", false, true},
		{"emergency registration", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loadCxTestDict(t)
			store := twoSubscribers()
			store.subs[0].SCSCF = strp(scscfA)
			store.subs[0].SCSCFRegState = intp(models.IMSRegStateRegistered)
			h := newCxTestHandlers(store)
			req := newUARRequest("311435000070570"+imsDomain, "sip:+16752012832"+imsDomain)
			req.NewAVP(avpUserAuthorizationType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(UATRegistrationAndCapabilities))
			if tc.emergency {
				req.NewAVP(avpUARFlags, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1))
			}
			ans, err := h.UAR(nil, wire(t, req))
			if err != nil {
				t.Fatalf("UAR failed: %v", err)
			}
			requireResultCodeSuccess(t, wire(t, ans))
			requireReassignPending(t, store.subs[0], tc.want)
		})
	}
}

// TS 29.228 §6.3.1 step 5: a MAR from another S-CSCF for a registered user
// "shall reset the flag and keep the S-CSCF restoration information".
func TestMAROverwriteResetsFlagKeepsRestorationInfo(t *testing.T) {
	sub := assignedSubscriber()
	sub.SCSCFReassignPending = boolp(true)
	sub.SCSCFRestorationInfo = []byte{1}
	h, store, _, _ := newMARTest(t, sub)

	runMAR(t, h, newMARRequest(scscfB, scscfBPeer, false))

	requireState(t, &store.sarStore, scscfB, models.IMSRegStateRegistered)
	requireReassignPending(t, store.sub, false)
	if !bytes.Equal(store.sub.SCSCFRestorationInfo, []byte{1}) {
		t.Fatalf("restoration information = %v, want it kept", store.sub.SCSCFRestorationInfo)
	}
}

// §8.1.2 with the flag set: REGISTRATION from the new S-CSCF overwrites the
// name and resets the flag (§6.1.2.1 step 5).
func TestSARRegistrationWithFlagOverwrites(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	store.sub.SCSCFReassignPending = boolp(true)
	saa := runSAR(t, h, sarWith(t, scscfB, SATRegistration))
	requireResultCodeSuccess(t, saa)
	requireState(t, store, scscfB, models.IMSRegStateRegistered)
	requireReassignPending(t, store.sub, false)
}

// NO_ASSIGNMENT with the flag set: "otherwise the HSS shall download the
// relevant user information"; the name and flag are unchanged.
func TestSARNoAssignmentWithFlag(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	store.sub.SCSCFReassignPending = boolp(true)
	saa := runSAR(t, h, sarWith(t, scscfB, SATNoAssignment))
	requireResultCodeSuccess(t, saa)
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
	requireReassignPending(t, store.sub, true)
}

// S-CSCF Restoration Information (TS 23.380 §4.6): stored by REGISTRATION,
// overwritten by RE_REGISTRATION, kept when not sent, returned on
// NO_ASSIGNMENT, and on UNREGISTERED_USER for a registered user with
// DIAMETER_ERROR_IN_ASSIGNMENT_TYPE and the profile (§6.1.2.1).
func TestSARRestorationInformation(t *testing.T) {
	h, store, pub := newSARTest(t, nil, nil)

	requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, SATRegistration, restorationInfo("<sip:ue1@192.0.2.1:5060>"))))
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
	if len(store.sub.SCSCFRestorationInfo) == 0 {
		t.Fatal("restoration information not stored")
	}
	if p := pub.got[len(pub.got)-1]; p.RestorationInfo == nil || len(*p.RestorationInfo) == 0 {
		t.Fatalf("GeoRed payload = %+v, want the restoration information", p)
	}

	requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, SATReRegistration, restorationInfo("<sip:ue2@192.0.2.2:5060>"))))
	requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, SATReRegistration)))

	saa := runSAR(t, h, sarWith(t, scscfA, SATNoAssignment))
	requireResultCodeSuccess(t, saa)
	if got := answerContact(t, saa); got != "<sip:ue2@192.0.2.2:5060>" {
		t.Fatalf("NO_ASSIGNMENT Contact = %q, want the RE_REGISTRATION one", got)
	}

	saa = runSAR(t, h, sarWith(t, scscfA, SATUnregisteredUser))
	requireExperimentalResult(t, saa, DiameterErrorInAssignmentType)
	if findCxAVP(saa, avpUserData, Vendor3GPP) == nil {
		t.Fatal("DIAMETER_ERROR_IN_ASSIGNMENT_TYPE without User-Data")
	}
	if got := answerContact(t, saa); got != "<sip:ue2@192.0.2.2:5060>" {
		t.Fatalf("UNREGISTERED_USER Contact = %q", got)
	}
	requireState(t, store, scscfA, models.IMSRegStateRegistered)
}

// TS 29.228 §6.1.2.1: REGISTRATION with Multiple-Registration-Indication for
// a registered identity with stored information: not overwritten, returned
// with the profile and DIAMETER_ERROR_IN_ASSIGNMENT_TYPE.
func TestSARMultipleRegistrationReturnsStoredInformation(t *testing.T) {
	h, store, _ := newSARTest(t, nil, nil)
	requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, SATRegistration, restorationInfo("<sip:ue1@192.0.2.1:5060>"))))
	stored := append([]byte(nil), store.sub.SCSCFRestorationInfo...)

	mri := diam.NewAVP(avpMultipleRegistrationIndication, avp.Vbit, Vendor3GPP, datatype.Enumerated(1))
	saa := runSAR(t, h, sarWith(t, scscfA, SATRegistration, mri, restorationInfo("<sip:ue9@192.0.2.9:5060>")))
	requireExperimentalResult(t, saa, DiameterErrorInAssignmentType)
	if got := answerContact(t, saa); got != "<sip:ue1@192.0.2.1:5060>" {
		t.Fatalf("Contact = %q, want the stored one", got)
	}
	if !bytes.Equal(store.sub.SCSCFRestorationInfo, stored) {
		t.Fatal("stored restoration information was overwritten")
	}
}

// De-registration clears the name, the restoration information and the flag;
// *_STORE_SERVER_NAME keeps the name and clears the information (§6.1.2.1).
func TestSARDeregistrationClearsRestorationState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		sat      int
		wantName string
		state    int
	}{
		{"USER_DEREGISTRATION", SATUserDeregistration, "", models.IMSRegStateNotRegistered},
		{"TIMEOUT_DEREGISTRATION_STORE_SERVER_NAME", SATTimeoutDeregistrationStoreServerName, scscfA, models.IMSRegStateUnregistered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
			store.sub.SCSCFRestorationInfo = []byte{1}
			store.sub.SCSCFReassignPending = boolp(true)
			requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, tc.sat)))
			requireState(t, store, tc.wantName, tc.state)
			if len(store.sub.SCSCFRestorationInfo) != 0 {
				t.Fatal("restoration information kept")
			}
			if tc.wantName == "" {
				requireReassignPending(t, store.sub, false)
			}
		})
	}
}

// UNREGISTERED_USER with the P-CSCF-Restoration-Indication for a registered
// user: "set the registration state ... as Unregistered and clear any S-CSCF
// Restoration Information" (§6.1.2.1).
func TestSARPCSCFRestorationClearsRestorationInformation(t *testing.T) {
	h, store, _ := newSARTest(t, strp(scscfA), intp(models.IMSRegStateRegistered))
	store.sub.SCSCFRestorationInfo = []byte{1}
	h.WithPCSCFRestorer(&fakeRestorer{supported: true})
	ans, err := h.SAR(nil, newRestorationSAR(scscfA, SATUnregisteredUser))
	if err != nil {
		t.Fatalf("SAR failed: %v", err)
	}
	ans = wire(t, ans)
	requireResultCodeSuccess(t, ans)
	requireState(t, store, scscfA, models.IMSRegStateUnregistered)
	if len(store.sub.SCSCFRestorationInfo) != 0 || findCxAVP(ans, avpSCSCFRestorationInfo, Vendor3GPP) != nil {
		t.Fatal("restoration information kept or returned")
	}
}

// TS 29.229 table 7.1.1, IMSRestorationInd: "If the S-CSCF does not support
// this feature, the HSS shall not send the IMS Restoration Information to the
// S-CSCF." The stored information stays for an S-CSCF that supports it.
func TestSARRestorationInformationNeedsFeature(t *testing.T) {
	h, store, _ := newSARTest(t, nil, nil)
	requireResultCodeSuccess(t, runSAR(t, h, sarWith(t, scscfA, SATRegistration, restorationInfo("<sip:ue1@192.0.2.1:5060>"))))

	// NO_ASSIGNMENT: the profile, no information.
	saa := runSAR(t, h, sarFrom(t, scscfA, SATNoAssignment))
	requireResultCodeSuccess(t, saa)
	if c := answerContact(t, saa); c != "" {
		t.Fatalf("NO_ASSIGNMENT Contact = %q, want no information", c)
	}
	// UNREGISTERED_USER while registered: as if none were stored (TS 23.380
	// §4.5.2): DIAMETER_SUCCESS, Unregistered.
	saa = runSAR(t, h, sarFrom(t, scscfA, SATUnregisteredUser))
	requireResultCodeSuccess(t, saa)
	if c := answerContact(t, saa); c != "" {
		t.Fatalf("UNREGISTERED_USER Contact = %q, want no information", c)
	}
	requireState(t, store, scscfA, models.IMSRegStateUnregistered)
	if len(store.sub.SCSCFRestorationInfo) == 0 {
		t.Fatal("stored information cleared")
	}
	saa = runSAR(t, h, sarWith(t, scscfA, SATNoAssignment))
	if c := answerContact(t, saa); c != "<sip:ue1@192.0.2.1:5060>" {
		t.Fatalf("NO_ASSIGNMENT with the feature: Contact = %q", c)
	}
}
