package sh

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// identityTemplate has the shape of the operator's iFC templates (SH-6):
// two +E.164 aliases, an IMSI-based identity and a barred one.
const identityTemplate = `<PublicIdentity>
    <Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
    <Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension>
</PublicIdentity>
<PublicIdentity>
    <Identity>tel:+{msisdn}</Identity>
    <Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension>
</PublicIdentity>
<PublicIdentity>
    <Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
</PublicIdentity>
<PublicIdentity>
    <BarringIndication>1</BarringIndication>
    <Identity>sip:barred-{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
</PublicIdentity>
<InitialFilterCriteria><Priority>10</Priority><ApplicationServer><ServerName>sip:as.example.invalid</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>`

const (
	testMSISDN   = "15550100"
	testIMSI     = "001010000000001"
	testIMPUPlus = "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org"
	testTelPlus  = "tel:+15550100"
	testIMPUIMSI = "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"
)

var allNonBarred = []string{testIMPUPlus, testTelPlus, testIMPUIMSI}

func identityStore(regState *int, withProfile bool) *shStore {
	store := newShStore()
	store.ifcs = map[int]*models.IFCProfile{1: {IFCProfileID: 1, XMLData: identityTemplate}}
	sub := &models.IMSSubscriber{MSISDN: testMSISDN, IMSI: ptr(testIMSI), SCSCFRegState: regState}
	if withProfile {
		sub.IFCProfileID = ptr(1)
	}
	store.addIMSSubscriber(sub)
	return store
}

// wire encodes and decodes the request, so the Sh dictionary has to know
// Identity-Set (TS 29.329 §6.3.10, code 708).
func wire(t *testing.T, req *diam.Message) *diam.Message {
	t.Helper()
	b, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func withIdentitySets(req *diam.Message, sets ...int32) *diam.Message {
	for _, s := range sets {
		req.NewAVP(avpIdentitySet, avp.Vbit, Vendor3GPP, datatype.Enumerated(s))
	}
	return req
}

func publicIdentifiers(t *testing.T, ans *diam.Message) []string {
	t.Helper()
	a := findAVPDirect(ans, avpUserData, Vendor3GPP)
	if a == nil {
		t.Fatal("missing User-Data AVP")
	}
	doc := string(a.Data.(datatype.OctetString))
	start, end := strings.Index(doc, "<PublicIdentifiers>"), strings.Index(doc, "</PublicIdentifiers>")
	if start < 0 || end < start {
		t.Fatalf("no PublicIdentifiers:\n%s", doc)
	}
	var out []string
	for _, part := range strings.Split(doc[start:end], "<IMSPublicIdentity>")[1:] {
		out = append(out, part[:strings.Index(part, "</IMSPublicIdentity>")])
	}
	return out
}

func requireIdentities(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("IMS Public Identities = %v, want %v", got, want)
	}
}

// TS 29.328 §7.6.2: Sh names the non-barred identities of the user profile
// the S-CSCF gets, for every Identity-Set value and when it is absent
// (ALL_IDENTITIES). The SMSC's MT target is the first SIP URI: the +E.164 one.
func TestUDR_PublicIdentitiesFromIFCTemplate(t *testing.T) {
	reg := models.IMSRegStateRegistered
	for _, tc := range []struct {
		name string
		sets []int32
	}{
		{"no Identity-Set", nil},
		{"ALL_IDENTITIES", []int32{IdentitySetAll}},
		{"REGISTERED_IDENTITIES, registered", []int32{IdentitySetRegistered}},
		{"IMPLICIT_IDENTITIES", []int32{IdentitySetImplicit}},
		// Without Cx AliasInd, all identities of the implicit set are
		// aliases (TS 29.228 Annex B.2.1; SH-6 Q86).
		{"ALIAS_IDENTITIES", []int32{IdentitySetAlias}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newShTestHandlers(identityStore(&reg, true))
			req := withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), tc.sets...)
			ans, err := h.UDR(nil, wire(t, req))
			if err != nil {
				t.Fatal(err)
			}
			requireResultCode(t, ans, diam.Success)
			requireIdentities(t, publicIdentifiers(t, ans), allNonBarred)
		})
	}
}

// Other Data-References carry the same identities (ALL); the SMSC asks for
// IMSUserState (11) by MSISDN.
func TestUDR_IMSUserStateByMSISDNNamesTemplateIdentities(t *testing.T) {
	reg := models.IMSRegStateRegistered
	h := newShTestHandlers(identityStore(&reg, true))
	ans, err := h.UDR(nil, wire(t, buildUDRByMSISDN([]byte{0x51, 0x55, 0x10, 0x00}, DataReferenceIMSUserState)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	requireIdentities(t, publicIdentifiers(t, ans), allNonBarred)
}

// TS 29.328 §7.6.2 REGISTERED_IDENTITIES: only identities "whose state is
// registered"; none, so no User-Data (§6.1.1.1 step 5, no Notif-Eff).
func TestUDR_RegisteredIdentitiesNotRegistered(t *testing.T) {
	for _, state := range []int{models.IMSRegStateNotRegistered, models.IMSRegStateUnregistered} {
		h := newShTestHandlers(identityStore(&state, true))
		req := withIdentitySets(buildUDRByPublicIdentity(testIMPUPlus, DataReferenceIMSPublicIdentity), IdentitySetRegistered)
		ans, err := h.UDR(nil, wire(t, req))
		if err != nil {
			t.Fatal(err)
		}
		requireResultCode(t, ans, diam.Success)
		if a := findAVPDirect(ans, avpUserData, Vendor3GPP); a != nil {
			t.Fatalf("state %d: User-Data present: %s", state, a.Data)
		}
	}
}

// No iFC profile: no identities (SH-6 Q88), so IMSPublicIdentity has no
// User-Data (§6.1.1.1 step 5); other Data-References keep the MSISDN.
func TestUDR_NoIFCProfileNoIdentities(t *testing.T) {
	h := newShTestHandlers(identityStore(nil, false))
	ans, err := h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	if a := findAVPDirect(ans, avpUserData, Vendor3GPP); a != nil {
		t.Fatalf("User-Data present: %s", a.Data)
	}

	ans, err = h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSUserState)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	requireIdentities(t, publicIdentifiers(t, ans), nil)
	if doc := string(findAVPDirect(ans, avpUserData, Vendor3GPP).Data.(datatype.OctetString)); !strings.Contains(doc, "<MSISDN>15550100</MSISDN>") {
		t.Fatalf("MSISDN missing:\n%s", doc)
	}
}

// More than one Identity-Set is Notif-Eff (TS 29.328 Annex C.1), which the
// HSS does not advertise. The UDR has no Supported-Features, so the answer
// must not be DIAMETER_ERROR_FEATURE_UNSUPPORTED (TS 29.229 §7.2.1): it is
// DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with the second (first extra)
// Identity-Set in Failed-AVP (RFC 6733 §7.1.5; SH-0, Q79).
func TestUDR_SeveralIdentitySetsOccursTooManyTimes(t *testing.T) {
	reg := models.IMSRegStateRegistered
	h := newShTestHandlers(identityStore(&reg, true))
	req := withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), IdentitySetAll, IdentitySetAlias)
	if _, err := req.FindAVP(avp.SupportedFeatures, Vendor3GPP); err == nil {
		t.Fatal("test UDR must carry no Supported-Features")
	}
	ans, err := h.UDR(nil, wire(t, req))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	if findAVPDirect(ans, avp.ExperimentalResult, 0) != nil {
		t.Fatal("answer must not carry Experimental-Result (no DIAMETER_ERROR_FEATURE_UNSUPPORTED)")
	}
	f := findAVPDirect(ans, avp.FailedAVP, 0)
	if f == nil {
		t.Fatal("missing Failed-AVP")
	}
	inner := f.Data.(*diam.GroupedAVP).AVP
	if len(inner) != 1 || inner[0].Code != avpIdentitySet {
		t.Fatalf("Failed-AVP = %v, want one Identity-Set", inner)
	}
	if got := int32(inner[0].Data.(datatype.Enumerated)); got != IdentitySetAlias {
		t.Fatalf("Failed-AVP Identity-Set = %d, want the second one (%d)", got, IdentitySetAlias)
	}
}

// TS 29.328 §7.6.2: the MSISDN is "not applicable" to IMPLICIT_IDENTITIES
// and ALIAS_IDENTITIES: DIAMETER_ERROR_OPERATION_NOT_ALLOWED (§6.1.1.1
// step 3, SH-6 Q92). ALL and REGISTERED stay valid for an MSISDN.
func TestUDR_IdentitySetNotApplicableToMSISDN(t *testing.T) {
	reg := models.IMSRegStateRegistered
	msisdn := []byte{0x51, 0x55, 0x10, 0x00}
	for _, set := range []int32{IdentitySetImplicit, IdentitySetAlias} {
		h := newShTestHandlers(identityStore(&reg, true))
		ans, err := h.UDR(nil, wire(t, withIdentitySets(buildUDRByMSISDN(msisdn, DataReferenceIMSPublicIdentity), set)))
		if err != nil {
			t.Fatal(err)
		}
		requireExperimentalResultCode(t, ans, DiameterErrorOperationNotAllowed)
	}
	for _, set := range []int32{IdentitySetAll, IdentitySetRegistered} {
		h := newShTestHandlers(identityStore(&reg, true))
		ans, err := h.UDR(nil, wire(t, withIdentitySets(buildUDRByMSISDN(msisdn, DataReferenceIMSPublicIdentity), set)))
		if err != nil {
			t.Fatal(err)
		}
		requireResultCode(t, ans, diam.Success)
		requireIdentities(t, publicIdentifiers(t, ans), allNonBarred)
	}
}

// An Identity-Set value TS 29.329 §6.3.10 does not define:
// DIAMETER_INVALID_AVP_VALUE with the AVP in Failed-AVP (RFC 6733 §7.1.5).
func TestUDR_UndefinedIdentitySetInvalidAVPValue(t *testing.T) {
	reg := models.IMSRegStateRegistered
	h := newShTestHandlers(identityStore(&reg, true))
	ans, err := h.UDR(nil, wire(t, withIdentitySets(buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity), 7)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.InvalidAVPValue)
	f := findAVPDirect(ans, avp.FailedAVP, 0)
	if f == nil {
		t.Fatal("missing Failed-AVP")
	}
	inner := f.Data.(*diam.GroupedAVP).AVP
	if len(inner) != 1 || inner[0].Code != avpIdentitySet {
		t.Fatalf("Failed-AVP = %v, want Identity-Set", inner)
	}
}

// A template that does not parse: DIAMETER_UNABLE_TO_COMPLY (TS 29.328
// §6.1.1.1, "If the HSS cannot fulfil the received request").
func TestUDR_UnparsableTemplateUnableToComply(t *testing.T) {
	store := identityStore(nil, true)
	store.ifcs[1] = &models.IFCProfile{IFCProfileID: 1, XMLData: "<PublicIdentity><Identity>"}
	h := newShTestHandlers(store)
	ans, _ := h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSUserState)))
	requireBaseUnableToComply(t, ans)
}
