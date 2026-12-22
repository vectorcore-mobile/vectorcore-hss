package sh

import (
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

func buildPUR(identity string, userData string) *diam.Message {
	req := diam.NewRequest(CmdProfileUpdate, AppIDSh, dict.Default)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("as.test;3;pur"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("as.test.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("hss.test.net"))
	req.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(identity)),
	}})
	req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(DataReferenceRepositoryData))
	req.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(userData))
	return req
}

// shData is a PUR User-Data with one RepositoryData; data "" leaves
// ServiceData out (a removal).
func shData(si string, seq string, data string) string {
	b := `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><RepositoryData><ServiceIndication>` + si +
		`</ServiceIndication><SequenceNumber>` + seq + `</SequenceNumber>`
	if data != "" {
		b += `<ServiceData>` + data + `</ServiceData>`
	}
	return b + `</RepositoryData></Sh-Data>`
}

func pur(t *testing.T, h *Handlers, req *diam.Message) *diam.Message {
	t.Helper()
	ans, err := h.PUR(nil, wire(t, req))
	if err != nil {
		t.Fatal(err)
	}
	return ans
}

// TS 29.328 §6.1.2.1 step 6, no data stored: sequence number 0 with Service
// Data creates it (DIAMETER_SUCCESS); the PUA has no Repository-Data-ID
// (table 6.1.2.2, D15). Any identity of the subscriber reaches it.
func TestPUR_CreateAndReadBack(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	data := `<MMTelServices xmlns:ss="http://uri.etsi.org/ngn/params/xml/simservs/xcap"><ss:x/></MMTelServices>`
	ans := pur(t, h, buildPUR(testIMPUIMSI, shData("NEW-SERVICE", "0", data)))
	requireResultCode(t, ans, diam.Success)
	if findAVPDirect(ans, 715, Vendor3GPP) != nil {
		t.Fatal("PUA carries Repository-Data-ID")
	}
	row := store.rows["NEW-SERVICE"]
	if row == nil || row.SequenceNumber != 0 || row.ServiceData != data || row.IMSSubscriberID != testSubID {
		t.Fatalf("stored = %+v", row)
	}
	got := udr(t, h, withServiceIndications(buildUDRByPublicIdentity(testTelPlus, DataReferenceRepositoryData), "NEW-SERVICE"))
	requireResultCode(t, got, diam.Success)
	if ud := findAVPDirect(got, avpUserData, Vendor3GPP); ud == nil || !strings.Contains(string(ud.Data.(datatype.OctetString)), data) {
		t.Fatalf("UDR after PUR: %v", ud)
	}
}

// Step 6, no data stored: a sequence number other than 0 is
// DIAMETER_ERROR_TRANSPARENT_DATA_OUT_OF_SYNC; no Service Data is
// DIAMETER_ERROR_OPERATION_NOT_ALLOWED.
func TestPUR_CreateRules(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData("NEW", "1", "<a/>"))), DiameterErrorTransparentDataOutOfSync)
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData("NEW", "0", ""))), DiameterErrorOperationNotAllowed)
	if _, ok := store.rows["NEW"]; ok {
		t.Fatal("refused create stored data")
	}
}

// Step 6, data stored (sequence number 3): n+1 updates; 0, n and n+2 are
// out of sync; without Service Data n+1 removes.
func TestPUR_UpdateAndRemoveRules(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	for _, seq := range []string{"0", "3", "5"} {
		requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, seq, "<b/>"))), DiameterErrorTransparentDataOutOfSync)
	}
	if store.rows[testSI].SequenceNumber != 3 {
		t.Fatal("refused update changed the data")
	}
	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", "<b/>"))), diam.Success)
	if r := store.rows[testSI]; r.SequenceNumber != 4 || r.ServiceData != "<b/>" {
		t.Fatalf("after update: %+v", r)
	}
	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "5", ""))), diam.Success)
	if _, ok := store.rows[testSI]; ok {
		t.Fatal("removal left the data")
	}
}

// "If n equals 65535, then the next modification or deletion of that
// transparent data shall be associated with a Sequence Number of 1"
// (§6.1.2.1).
func TestPUR_SequenceNumberWraps(t *testing.T) {
	store := newRepoStore()
	store.rows[testSI].SequenceNumber = 65535
	h := newShTestHandlers(store)
	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "1", "<c/>"))), diam.Success)
	if store.rows[testSI].SequenceNumber != 1 {
		t.Fatalf("sequence number = %d, want 1", store.rows[testSI].SequenceNumber)
	}
}

// Step 6 order (D7): the size check (DIAMETER_ERROR_TOO_MUCH_DATA, more than
// models.MaxShServiceData) comes after the sequence check.
func TestPUR_TooMuchDataAfterSequenceCheck(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	big := "<big>" + strings.Repeat("x", 64<<10) + "</big>"
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "9", big))), DiameterErrorTransparentDataOutOfSync)
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", big))), DiameterErrorTooMuchData)
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData("NEW", "0", big))), DiameterErrorTooMuchData)
	if store.rows[testSI].SequenceNumber != 3 || store.rows["NEW"] != nil {
		t.Fatal("too much data was stored")
	}
}

// User-Data that is not one RepositoryData per ShDataType_Rel17.xsd:
// DIAMETER_ERROR_USER_DATA_NOT_RECOGNIZED (Q93, Q107, Q108).
func TestPUR_UserDataNotRecognized(t *testing.T) {
	two := `<Sh-Data><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber><ServiceData><a/></ServiceData></RepositoryData>` +
		`<RepositoryData><ServiceIndication>B</ServiceIndication><SequenceNumber>0</SequenceNumber><ServiceData><b/></ServiceData></RepositoryData></Sh-Data>`
	cases := map[string]string{
		"not XML":                         "<Sh-Data><RepositoryData>",
		"wrong root":                      `<ShData><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber></RepositoryData></ShData>`,
		"root in a namespace":             `<Sh-Data xmlns="urn:x"><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber><ServiceData><a/></ServiceData></RepositoryData></Sh-Data>`,
		"several RepositoryData (Q107)":   two,
		"no RepositoryData (Q108)":        `<Sh-Data></Sh-Data>`,
		"other data (Q108)":               `<Sh-Data><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber><ServiceData><a/></ServiceData></RepositoryData><Sh-IMS-Data/></Sh-Data>`,
		"no SequenceNumber":               `<Sh-Data><RepositoryData><ServiceIndication>A</ServiceIndication><ServiceData><a/></ServiceData></RepositoryData></Sh-Data>`,
		"SequenceNumber out of range":     shData("A", "65536", "<a/>"),
		"SequenceNumber not a number":     shData("A", "x", "<a/>"),
		"ServiceData with two elements":   shData("A", "0", "<a/><b/>"),
		"ServiceData with text":           shData("A", "0", "text<a/>"),
		"ServiceData with only text":      shData("A", "0", "text"),
		"prefix declared outside":         `<Sh-Data xmlns:ss="urn:s"><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber><ServiceData><ss:a/></ServiceData></RepositoryData></Sh-Data>`,
		"unknown element in no namespace": `<Sh-Data><RepositoryData><ServiceIndication>A</ServiceIndication><SequenceNumber>0</SequenceNumber><Foo/></RepositoryData></Sh-Data>`,
	}
	for name, doc := range cases {
		store := newRepoStore()
		h := newShTestHandlers(store)
		ans := pur(t, h, buildPUR(testTelPlus, doc))
		requireExperimentalResultCode(t, ans, DiameterErrorUserDataNotRecognized)
		if len(store.rows) != 1 {
			t.Fatalf("%s: data changed", name)
		}
	}
}

// Step 1 (§6.2, Q74 revised): only RepositoryData can be updated, and only
// from an authorized realm: DIAMETER_ERROR_USER_DATA_CANNOT_BE_MODIFIED.
func TestPUR_NotAllowedToModify(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	req := buildPUR(testTelPlus, shData(testSI, "4", "<b/>"))
	for i, a := range req.AVP {
		if a.Code == avpDataReference {
			req.AVP[i] = diam.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(DataReferenceIMSUserState))
		}
	}
	requireExperimentalResultCode(t, pur(t, h, req), DiameterErrorUserDataCannotBeModified)
	requireExperimentalResultCode(t, pur(t, h, setOriginRealm(buildPUR(testTelPlus, shData(testSI, "4", "<b/>")), "other.example")),
		DiameterErrorUserDataCannotBeModified)
	if store.rows[testSI].SequenceNumber != 3 || len(store.msisdnLookups) != 0 {
		t.Fatal("refused PUR changed data or looked up the user")
	}
}

// Several Data-References need Update-Eff-Enhance (TS 29.329 §6.1.3 NOTE):
// DIAMETER_AVP_OCCURS_TOO_MANY_TIMES (Q79, D16); Update-Eff required with
// the M bit: DIAMETER_ERROR_FEATURE_UNSUPPORTED.
func TestPUR_SeveralDataReferencesAndUpdateEff(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildPUR(testTelPlus, shData(testSI, "4", "<b/>"))
	req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(DataReferenceRepositoryData))
	ans := pur(t, h, req)
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	if inner := failedAVPs(t, ans); len(inner) != 1 || inner[0].Code != avpDataReference {
		t.Fatalf("Failed-AVP = %v", inner)
	}
	ans = pur(t, h, withSupportedFeatures(buildPUR(testTelPlus, shData(testSI, "4", "<b/>")), true, 1<<1))
	requireExperimentalResultCode(t, ans, DiameterErrorFeatureUnsupported)
	requireShFeatureList(t, ans, featureNotifEff)
}

// The ABNF's required User-Data: DIAMETER_MISSING_AVP (RFC 6733 §7.1.5).
func TestPUR_MissingUserData(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildPUR(testTelPlus, "")
	out := diam.NewRequest(CmdProfileUpdate, AppIDSh, dict.Default)
	for _, a := range req.AVP {
		if a.Code != avpUserData {
			out.AddAVP(a)
		}
	}
	ans := pur(t, h, out)
	requireResultCode(t, ans, diam.MissingAVP)
	if inner := failedAVPs(t, ans); len(inner) != 1 || inner[0].Code != avpUserData {
		t.Fatalf("Failed-AVP = %v", inner)
	}
}

// Steps 2, 2a, 3: unknown user 5001; User-Name of another user 5002; an
// MSISDN as key 5101.
func TestPUR_UserChecks(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	requireExperimentalResultCode(t, pur(t, h, buildPUR("tel:+15550199", shData(testSI, "4", "<b/>"))), DiameterErrorUserUnknown)

	req := buildPUR(testTelPlus, shData(testSI, "4", "<b/>"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("001010000000002@ims.mnc001.mcc001.3gppnetwork.org"))
	requireExperimentalResultCode(t, pur(t, h, req), DiameterErrorIdentitiesDontMatch)

	byMSISDN := diam.NewRequest(CmdProfileUpdate, AppIDSh, dict.Default)
	for _, a := range buildPUR(testTelPlus, shData(testSI, "4", "<b/>")).AVP {
		if a.Code == avpUserIdentity {
			byMSISDN.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpMSISDN, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString([]byte{0x51, 0x55, 0x10, 0x00})),
			}})
			continue
		}
		byMSISDN.AddAVP(a)
	}
	requireExperimentalResultCode(t, pur(t, h, byMSISDN), DiameterErrorOperationNotAllowed)
}

// Step 5 (Q95 test 1): the store reports an update in progress:
// DIAMETER_PRIOR_UPDATE_IN_PROGRESS.
func TestPUR_PriorUpdateInProgress(t *testing.T) {
	store := newRepoStore()
	store.busy = true
	h := newShTestHandlers(store)
	requireExperimentalResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", "<b/>"))), DiameterPriorUpdateInProgress)
}
