package sh

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// SH-3b: Notif-Eff (TS 29.329 table 7.1.1, feature list 1 bit 0, "M").

// notifEff adds Supported-Features naming Notif-Eff with the M bit.
func notifEff(req *diam.Message) *diam.Message {
	return withSupportedFeatures(req, true, featureNotifEff)
}

func withDataReferences(req *diam.Message, refs ...int32) *diam.Message {
	for _, r := range refs {
		req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(r))
	}
	return req
}

const (
	shIMPUPlus = `<IMSPublicIdentity>` + testIMPUPlus + `</IMSPublicIdentity>`
	shTelPlus  = `<IMSPublicIdentity>` + testTelPlus + `</IMSPublicIdentity>`
	shIMPUIMSI = `<IMSPublicIdentity>` + testIMPUIMSI + `</IMSPublicIdentity>`
)

// TS 29.328 §6.1.1.1 step 5 with Notif-Eff: "the data pertinent to all the
// requested Data References, Service Indications and Identity Sets" in one
// Sh-Data, in tSh-Data order whatever the request order; data not available
// in the empty forms: RepositoryData with Service Indication and Sequence
// Number (0, Q110b) but no ServiceData, empty SCSCFName, empty IFCs. The
// same Service-Indication twice is one (Q132).
func TestUDR_NotifEffAllDataReferences(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN)
	req = withDataReferences(req, DataReferenceRepositoryData, DataReferenceIMSPublicIdentity,
		DataReferenceSCSCFName, DataReferenceIMSUserState, DataReferenceInitialFilterCriteria)
	req = withServiceIndications(req, testSI, "ABSENT", testSI)
	req = withServerName(req, "sip:other-as.example.invalid")
	ans := udr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.Success)
	requireShFeatureList(t, ans, featureNotifEff)
	want := xmlDecl + `<Sh-Data>` +
		`<PublicIdentifiers>` + shIMPUPlus + shTelPlus + shIMPUIMSI + `<MSISDN>15550100</MSISDN></PublicIdentifiers>` +
		`<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>3</SequenceNumber><ServiceData>` + testServiceData + `</ServiceData></RepositoryData>` +
		`<RepositoryData><ServiceIndication>ABSENT</ServiceIndication><SequenceNumber>0</SequenceNumber></RepositoryData>` +
		`<Sh-IMS-Data><SCSCFName></SCSCFName><IFCs></IFCs><IMSUserState>1</IMSUserState></Sh-IMS-Data>` +
		`</Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}
}

// TS 29.328 Annex C.1: with Notif-Eff and more than one Identity Set,
// PublicIdentifiers carries only the MSISDN; the identity sets go into
// Sh-Data/Extension in the tSh-Data-Extension order. An empty set (not
// registered) is the empty element (Q130); the same set twice is one (Q132).
func TestUDR_NotifEffSeveralIdentitySets(t *testing.T) {
	h := newShTestHandlers(identityStore(nil, true))
	req := withDataReferences(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), DataReferenceMSISDN)
	req = withIdentitySets(req, IdentitySetAll, IdentitySetRegistered, IdentitySetAll)
	ans := udr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.Success)
	want := xmlDecl + `<Sh-Data><PublicIdentifiers><MSISDN>15550100</MSISDN></PublicIdentifiers>` +
		`<Extension><RegisteredIdentities></RegisteredIdentities>` +
		`<AllIdentities>` + shIMPUPlus + shTelPlus + shIMPUIMSI + `</AllIdentities></Extension></Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}

	// Without DR 17 there is no PublicIdentifiers at all.
	req = withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), IdentitySetImplicit, IdentitySetAlias)
	ans = udr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.Success)
	want = xmlDecl + `<Sh-Data><Extension>` +
		`<ImplicitIdentities>` + shIMPUPlus + shTelPlus + shIMPUIMSI + `</ImplicitIdentities>` +
		`<AliasIdentities>` + shIMPUPlus + shTelPlus + shIMPUIMSI + `</AliasIdentities></Extension></Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}

	// One Identity-Set given twice is one set: PublicIdentifiers (Annex C.1,
	// "when AS requires only one identity set").
	req = withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), IdentitySetAll, IdentitySetAll)
	ans = udr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.Success)
	want = xmlDecl + `<Sh-Data><PublicIdentifiers>` + shIMPUPlus + shTelPlus + shIMPUIMSI + `</PublicIdentifiers></Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}
}

// Step 5 with Notif-Eff: "If none of the requested data is available to the
// HSS, the HSS shall not include the User-Data AVP" (still success). Only
// some unavailable: the empty forms (empty PublicIdentifiers).
func TestUDR_NotifEffNoneAvailable(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := withDataReferences(buildUDRByPublicIdentity(testTelPlus, DataReferenceRepositoryData), DataReferenceSCSCFName)
	ans := udr(t, h, notifEff(withServiceIndications(req, "ABSENT")))
	requireResultCode(t, ans, diam.Success)
	noUserData(t, ans)

	h = newShTestHandlers(identityStore(nil, true))
	req = withDataReferences(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), DataReferenceIMSUserState)
	ans = udr(t, h, notifEff(withIdentitySets(req, IdentitySetRegistered)))
	requireResultCode(t, ans, diam.Success)
	want := xmlDecl + `<Sh-Data><PublicIdentifiers></PublicIdentifiers><Sh-IMS-Data><IMSUserState>0</IMSUserState></Sh-IMS-Data></Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}
}

// Step 3: "(if Notif-Eff is in use: for all the Data-References)": an MSISDN
// is the key of MSISDN (17) but not of IMSUserState (11):
// DIAMETER_ERROR_OPERATION_NOT_ALLOWED. Step 1 likewise for every
// Data-Reference (5102). Each Identity-Set value is checked (5004 with it in
// Failed-AVP; IMPLICIT by MSISDN 5101).
func TestUDR_NotifEffChecksEveryValue(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	msisdn := []byte{0x51, 0x55, 0x10, 0x00}
	req := withDataReferences(buildUDRByMSISDN(msisdn, DataReferenceMSISDN), DataReferenceIMSUserState)
	requireExperimentalResultCode(t, udr(t, h, notifEff(req)), DiameterErrorOperationNotAllowed)

	req = withDataReferences(buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN), 14)
	requireExperimentalResultCode(t, udr(t, h, notifEff(req)), DiameterErrorUserDataCannotBeRead)

	req = withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), IdentitySetAll, 9)
	ans := udr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.InvalidAVPValue)
	if f := failedAVPs(t, ans); len(f) != 1 || f[0].Code != avpIdentitySet || f[0].Data.(datatype.Enumerated) != 9 {
		t.Fatalf("Failed-AVP %v", f)
	}

	req = withIdentitySets(buildUDRByMSISDN(msisdn, DataReferenceIMSPublicIdentity), IdentitySetAll, IdentitySetImplicit)
	requireExperimentalResultCode(t, udr(t, h, notifEff(req)), DiameterErrorOperationNotAllowed)
}

// Notif-Eff is in use only when the AS indicates bit 0: Supported-Features
// without it keep the Q79 rule (5009 for a second Data-Reference).
func TestUDR_NotifEffNotIndicated(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := withDataReferences(buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN), DataReferenceIMSUserState)
	ans := udr(t, h, withSupportedFeatures(req, false, 0))
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	requireShFeatureList(t, ans, featureNotifEff)
}

// TS 29.329 §6.1.1 "*{ Data-Reference }": none is DIAMETER_MISSING_AVP with
// an example Data-Reference in Failed-AVP (RFC 6733 §7.1.5).
func TestUDR_NoDataReference(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN)
	req = withoutAVP(req, avpDataReference)
	ans := udr(t, h, req)
	requireResultCode(t, ans, diam.MissingAVP)
	if f := failedAVPs(t, ans); len(f) != 1 || f[0].Code != avpDataReference {
		t.Fatalf("Failed-AVP %v", f)
	}
}

// Service-Indications without Data-Reference 0 are not read (Q131).
func TestUDR_ServiceIndicationWithoutRepositoryData(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := withServiceIndications(buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN), testSI)
	ans := udr(t, h, req)
	requireResultCode(t, ans, diam.Success)
	if got, want := userData(t, ans), xmlDecl+`<Sh-Data><PublicIdentifiers><MSISDN>15550100</MSISDN></PublicIdentifiers></Sh-Data>`; got != want {
		t.Fatalf("User-Data %s", got)
	}
}

// withoutAVP rebuilds req without the AVPs of one 3GPP code.
func withoutAVP(req *diam.Message, code uint32) *diam.Message {
	out := diam.NewRequest(req.Header.CommandCode, req.Header.ApplicationID, req.Dictionary())
	for _, a := range req.AVP {
		if a.Code == code && a.VendorID == Vendor3GPP {
			continue
		}
		out.AddAVP(a)
	}
	return out
}

func storeWithTwoServiceIndications() *repoStore {
	store := newRepoStore()
	store.rows["SECOND"] = &models.ShRepositoryData{IMSSubscriberID: testSubID, ServiceIndication: "SECOND",
		SequenceNumber: 8, ServiceData: "<second/>"}
	return store
}

// TS 29.328 §6.1.3.1 step 8 with Notif-Eff: each Service-Indication is "a
// request to establish a separate notification request"; with
// Send-Data-Indication (step 10) one Sh-Data with a RepositoryData per
// Service-Indication. Unsubscribe removes them all. The SNA carries the SNR
// feature list (Notif-Eff).
func TestSNR_NotifEffSeveralServiceIndications(t *testing.T) {
	store := storeWithTwoServiceIndications()
	h := newShTestHandlers(store)
	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI, "SECOND", testSI)
	req.NewAVP(avpSendDataIndication, avp.Vbit, Vendor3GPP, datatype.Enumerated(SendDataIndicationUserDataRequested))
	ans := snr(t, h, notifEff(req))
	requireResultCode(t, ans, diam.Success)
	requireShFeatureList(t, ans, featureNotifEff)
	if len(store.subs) != 2 || store.subs[0].ServiceIndication != testSI || store.subs[1].ServiceIndication != "SECOND" {
		t.Fatalf("subscriptions %+v", store.subs)
	}
	want := xmlDecl + `<Sh-Data>` +
		`<RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>3</SequenceNumber><ServiceData>` + testServiceData + `</ServiceData></RepositoryData>` +
		`<RepositoryData><ServiceIndication>SECOND</ServiceIndication><SequenceNumber>8</SequenceNumber><ServiceData><second/></ServiceData></RepositoryData>` +
		`</Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}

	ans = snr(t, h, notifEff(buildSNR(testTelPlus, SubsReqTypeUnsubscribe, testSI, "SECOND")))
	requireResultCode(t, ans, diam.Success)
	if len(store.subs) != 0 {
		t.Fatalf("subscriptions after unsubscribe %+v", store.subs)
	}
}

// Steps 7 and 8: "If one of them is unsuccessful, the HSS shall return the
// Result code with the relevant Diameter error value and come back to the
// situation regarding to subscriptions as before": one absent
// Service-Indication (5106), or one Data-Reference other than 0 (5104,
// Q109), changes no subscription.
func TestSNR_NotifEffAllOrNothing(t *testing.T) {
	store := storeWithTwoServiceIndications()
	h := newShTestHandlers(store)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, "SECOND")), diam.Success)

	ans := snr(t, h, notifEff(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI, "ABSENT")))
	requireExperimentalResultCode(t, ans, DiameterErrorSubsDataAbsent)
	ans = snr(t, h, notifEff(buildSNR(testTelPlus, SubsReqTypeUnsubscribe, "SECOND", "ABSENT")))
	requireExperimentalResultCode(t, ans, DiameterErrorSubsDataAbsent)
	req := withDataReferences(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), DataReferenceIMSUserState)
	requireExperimentalResultCode(t, snr(t, h, notifEff(req)), DiameterErrorUserDataCannotBeNotified)

	if len(store.subs) != 1 || store.subs[0].ServiceIndication != "SECOND" {
		t.Fatalf("subscriptions changed: %+v", store.subs)
	}
}

// Notif-Eff in use for SNR: several Identity-Sets are not refused (they key
// only IMSPublicIdentity, table 7.6.1, not read for RepositoryData).
func TestSNR_NotifEffIdentitySetsNotRead(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	req := withIdentitySets(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), IdentitySetAll, IdentitySetRegistered)
	requireResultCode(t, snr(t, h, notifEff(req)), diam.Success)
	req = withIdentitySets(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), IdentitySetAll, IdentitySetRegistered)
	requireResultCode(t, snr(t, h, req), diam.AVPOccursTooManyTimes)
}
