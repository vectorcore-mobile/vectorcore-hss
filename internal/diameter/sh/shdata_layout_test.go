package sh

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// HSS-29: Sh-Data per ShDataType_Rel17.xsd (no namespace), with only the
// element of the requested Data Reference (TS 29.328 §6.1.1.1 step 5).

const twoASTemplate = `<PublicIdentity><Identity>tel:+{msisdn}</Identity></PublicIdentity>
<InitialFilterCriteria><Priority>10</Priority><ApplicationServer><ServerName>sip:tas.ims.example.invalid:5060;transport=tcp</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>20</Priority><ApplicationServer><ServerName>sip:smsc.ims.example.invalid</ServerName></ApplicationServer></InitialFilterCriteria>
<InitialFilterCriteria><Priority>30</Priority><ApplicationServer><ServerName>sip:tas.ims.example.invalid:5060;transport=tcp</ServerName></ApplicationServer><ProfilePartIndicator>1</ProfilePartIndicator></InitialFilterCriteria>`

func layoutHandlers(sub *models.IMSSubscriber) *Handlers {
	store := newShStore()
	store.ifcs = map[int]*models.IFCProfile{1: {IFCProfileID: 1, XMLData: twoASTemplate}}
	sub.MSISDN, sub.IMSI, sub.IFCProfileID = testMSISDN, ptr(testIMSI), ptr(1)
	store.addIMSSubscriber(sub)
	return newShTestHandlers(store)
}

func userData(t *testing.T, ans *diam.Message) string {
	t.Helper()
	a := findAVPDirect(ans, avpUserData, Vendor3GPP)
	if a == nil {
		t.Fatal("missing User-Data AVP")
	}
	return string(a.Data.(datatype.OctetString))
}

func noUserData(t *testing.T, ans *diam.Message) {
	t.Helper()
	if a := findAVPDirect(ans, avpUserData, Vendor3GPP); a != nil {
		t.Fatalf("User-Data present: %s", a.Data)
	}
}

func withServerName(req *diam.Message, name string) *diam.Message {
	req.NewAVP(avpServerName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(name))
	return req
}

const xmlDecl = `<?xml version="1.0" encoding="UTF-8"?>`

func TestUDR_ShDataLayoutPerDataReference(t *testing.T) {
	reg := models.IMSRegStateRegistered
	scscf := "sip:scscf.ims.example.invalid:6060"
	h := layoutHandlers(&models.IMSSubscriber{SCSCFRegState: &reg, SCSCF: &scscf})
	for _, tc := range []struct {
		name string
		req  *diam.Message
		want string
	}{
		{"10 IMSPublicIdentity", buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSPublicIdentity),
			`<Sh-Data><PublicIdentifiers><IMSPublicIdentity>tel:+15550100</IMSPublicIdentity></PublicIdentifiers></Sh-Data>`},
		{"11 IMSUserState", buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSUserState),
			`<Sh-Data><Sh-IMS-Data><IMSUserState>1</IMSUserState></Sh-IMS-Data></Sh-Data>`},
		{"12 S-CSCFName", buildUDRByPublicIdentity(testTelPlus, DataReferenceSCSCFName),
			`<Sh-Data><Sh-IMS-Data><SCSCFName>sip:scscf.ims.example.invalid:6060</SCSCFName></Sh-IMS-Data></Sh-Data>`},
		{"17 MSISDN by IMPU", buildUDRByPublicIdentity(testTelPlus, DataReferenceMSISDN),
			`<Sh-Data><PublicIdentifiers><MSISDN>15550100</MSISDN></PublicIdentifiers></Sh-Data>`},
		{"17 MSISDN by MSISDN", buildUDRByMSISDN([]byte{0x51, 0x55, 0x10, 0x00}, DataReferenceMSISDN),
			`<Sh-Data><PublicIdentifiers><MSISDN>15550100</MSISDN></PublicIdentifiers></Sh-Data>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ans, err := h.UDR(nil, wire(t, tc.req))
			if err != nil {
				t.Fatal(err)
			}
			requireResultCode(t, ans, diam.Success)
			if got := userData(t, ans); got != xmlDecl+tc.want {
				t.Fatalf("User-Data:\n%s\nwant\n%s", got, xmlDecl+tc.want)
			}
		})
	}
}

// §6.1.1: iFCs "limited to those ... relevant to the requesting AS", the
// ServerName compared with Server-Name as SIP URIs (RFC 3261 §19.1.4, Q122).
func TestUDR_IFCsOfTheRequestingAS(t *testing.T) {
	h := layoutHandlers(&models.IMSSubscriber{})
	req := withServerName(buildUDRByPublicIdentity(testTelPlus, DataReferenceInitialFilterCriteria),
		"SIP:TAS.ims.example.invalid:5060;Transport=TCP;lr")
	ans, err := h.UDR(nil, wire(t, req))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	want := xmlDecl + `<Sh-Data><Sh-IMS-Data><IFCs>` +
		`<InitialFilterCriteria><Priority>10</Priority><ApplicationServer><ServerName>sip:tas.ims.example.invalid:5060;transport=tcp</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer></InitialFilterCriteria>` +
		`<InitialFilterCriteria><Priority>30</Priority><ApplicationServer><ServerName>sip:tas.ims.example.invalid:5060;transport=tcp</ServerName></ApplicationServer><ProfilePartIndicator>1</ProfilePartIndicator></InitialFilterCriteria>` +
		`</IFCs></Sh-IMS-Data></Sh-Data>`
	if got := userData(t, ans); got != want {
		t.Fatalf("User-Data:\n%s\nwant\n%s", got, want)
	}

	// No port: another URI (§19.1.4), no iFC of this AS: no User-Data.
	ans, _ = h.UDR(nil, wire(t, withServerName(buildUDRByPublicIdentity(testTelPlus, DataReferenceInitialFilterCriteria),
		"sip:tas.ims.example.invalid;transport=tcp")))
	requireResultCode(t, ans, diam.Success)
	noUserData(t, ans)
}

// Q121: no Server-Name with Data-Reference 13: DIAMETER_MISSING_AVP with an
// example Server-Name in Failed-AVP.
func TestUDR_IFCsWithoutServerName(t *testing.T) {
	h := layoutHandlers(&models.IMSSubscriber{})
	ans, err := h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, DataReferenceInitialFilterCriteria)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.MissingAVP)
	f := findAVPDirect(ans, avp.FailedAVP, 0)
	if f == nil {
		t.Fatal("missing Failed-AVP")
	}
	inner := f.Data.(*diam.GroupedAVP).AVP
	if len(inner) != 1 || inner[0].Code != avpServerName || inner[0].VendorID != Vendor3GPP {
		t.Fatalf("Failed-AVP %+v", inner)
	}
}

// Table 7.6.1: an MSISDN is no access key for 11, 12 and 13 (§6.1.1.1 step
// 3: DIAMETER_ERROR_OPERATION_NOT_ALLOWED).
func TestUDR_MSISDNNoAccessKey(t *testing.T) {
	reg := models.IMSRegStateRegistered
	h := layoutHandlers(&models.IMSSubscriber{SCSCFRegState: &reg})
	for _, ref := range []int32{DataReferenceIMSUserState, DataReferenceSCSCFName, DataReferenceInitialFilterCriteria} {
		req := buildUDRByMSISDN([]byte{0x51, 0x55, 0x10, 0x00}, ref)
		if ref == DataReferenceInitialFilterCriteria {
			withServerName(req, "sip:smsc.ims.example.invalid")
		}
		ans, err := h.UDR(nil, wire(t, req))
		if err != nil {
			t.Fatal(err)
		}
		requireExperimentalResultCode(t, ans, DiameterErrorOperationNotAllowed)
	}
}

// Q123: Location Information (14) and User State (15) are not in the
// permissions list: DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ.
func TestUDR_LocationAndUserStateNotReadable(t *testing.T) {
	h := layoutHandlers(&models.IMSSubscriber{})
	for _, ref := range []int32{DataReferenceLocationInformation, DataReferenceUserState} {
		ans, err := h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, ref)))
		if err != nil {
			t.Fatal(err)
		}
		requireExperimentalResultCode(t, ans, DiameterErrorUserDataCannotBeRead)
	}
}

// §7.6.4 without an S-CSCF: data not available, no User-Data (§6.1.1.1
// step 5, no Notif-Eff).
func TestUDR_SCSCFNameNotAssigned(t *testing.T) {
	h := layoutHandlers(&models.IMSSubscriber{})
	ans, err := h.UDR(nil, wire(t, buildUDRByPublicIdentity(testTelPlus, DataReferenceSCSCFName)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	noUserData(t, ans)
}
