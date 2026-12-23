package ims

import (
	"encoding/xml"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func TestNormalizeMNC(t *testing.T) {
	if got := NormalizeMNC("99"); got != "099" {
		t.Fatalf("NormalizeMNC(99) = %q, want %q", got, "099")
	}
	if got := NormalizeMNC("435"); got != "435" {
		t.Fatalf("NormalizeMNC(435) = %q, want %q", got, "435")
	}
}

func TestBuildCxUserDataPadsTwoDigitMNCInDomainAndIFCTemplate(t *testing.T) {
	imsi := "999990000000001"
	sub := &models.IMSSubscriber{
		IMSI:   &imsi,
		MSISDN: "15551234567",
	}
	ifc := &models.IFCProfile{
		XMLData: `<PublicIdentity><Identity>sip:{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>`,
	}

	got := BuildCxUserData(sub, ifc, "999", "99")

	if !strings.Contains(got, "<PrivateID>999990000000001@ims.mnc099.mcc999.3gppnetwork.org</PrivateID>") {
		t.Fatalf("private ID did not use padded MNC: %s", got)
	}
	if !strings.Contains(got, "sip:15551234567@ims.mnc099.mcc999.3gppnetwork.org") {
		t.Fatalf("IFC template did not use padded MNC: %s", got)
	}
}

// The Sh identities and iFCs come from the rendered Cx profile, so they use
// the padded MNC too; Sh-Data carries no IMS Private Identity (HSS-29).
func TestShDataPadsTwoDigitMNCInIFCTemplate(t *testing.T) {
	imsi := "999990000000001"
	sub := &models.IMSSubscriber{
		IMSI:   &imsi,
		MSISDN: "15551234567",
	}
	ifc := &models.IFCProfile{
		XMLData: `<PublicIdentity><Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity></PublicIdentity>` +
			`<InitialFilterCriteria><ApplicationServer><ServerName>sip:tas.ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</ServerName></ApplicationServer></InitialFilterCriteria>`,
	}
	ids, err := CxPublicIdentities(sub, ifc, "999", "99")
	if err != nil {
		t.Fatal(err)
	}
	got := ShDataPublicIdentifiers(NonBarred(ids))
	if !strings.Contains(got, "<IMSPublicIdentity>sip:+15551234567@ims.mnc099.mcc999.3gppnetwork.org</IMSPublicIdentity>") {
		t.Fatalf("public identity did not use padded MNC: %s", got)
	}
	ifcs, err := CxInitialFilterCriteria(sub, ifc, "999", "99")
	if err != nil || len(ifcs) != 1 || ifcs[0].ServerName != "sip:tas.ims.mnc099.mcc999.3gppnetwork.org" {
		t.Fatalf("iFCs %+v, %v", ifcs, err)
	}
	if got := ShDataIFCs(ifcs); strings.Contains(got, "IMSPrivateUserIdentity") || strings.Contains(got, "xmlns") {
		t.Fatalf("Sh-Data: %s", got)
	}
}

// testTemplate has the shape of the operator's iFC templates: two +E.164
// aliases, an IMSI-based identity, a barred one, and an iFC.
const testTemplate = `<PublicIdentity>
    <Identity>sip:+{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
    <Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension>
</PublicIdentity>
<PublicIdentity>
    <Identity>tel:+{msisdn}</Identity>
    <Extension><IdentityType>0</IdentityType><Extension><AliasIdentityGroupID>1</AliasIdentityGroupID></Extension></Extension>
</PublicIdentity>
<PublicIdentity>
    <Identity>sip:{imsi}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
    <Extension><IdentityType>0</IdentityType></Extension>
</PublicIdentity>
<PublicIdentity>
    <BarringIndication>1</BarringIndication>
    <Identity>sip:barred-{msisdn}@ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</Identity>
</PublicIdentity>
<InitialFilterCriteria>
    <Priority>10</Priority>
    <ApplicationServer><ServerName>sip:as.example.invalid</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
</InitialFilterCriteria>`

// TS 29.328 §7.6.2: Sh names the identities of the user profile the S-CSCF
// gets (BuildCxUserData), in its order, without the barred ones.
func TestCxPublicIdentitiesFromTemplate(t *testing.T) {
	imsi := "001010000000001"
	sub := &models.IMSSubscriber{MSISDN: "15550100", IMSI: &imsi}
	ids, err := CxPublicIdentities(sub, &models.IFCProfile{XMLData: testTemplate}, "001", "01")
	if err != nil {
		t.Fatal(err)
	}
	want := []PublicIdentity{
		{Identity: "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org"},
		{Identity: "tel:+15550100"},
		{Identity: "sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org"},
		{Identity: "sip:barred-15550100@ims.mnc001.mcc001.3gppnetwork.org", Barred: true},
	}
	if len(ids) != len(want) {
		t.Fatalf("identities = %+v, want %+v", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("identity %d = %+v, want %+v", i, ids[i], want[i])
		}
	}
	if got := strings.Join(NonBarred(ids), ","); got != "sip:+15550100@ims.mnc001.mcc001.3gppnetwork.org,tel:+15550100,sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("NonBarred = %s", got)
	}

	// TS 29.228 Annex B.2.1: tBool is xs:boolean, "true" is barred too.
	ids, err = CxPublicIdentities(sub, &models.IFCProfile{XMLData: `<PublicIdentity><BarringIndication>true</BarringIndication><Identity>tel:+{msisdn}</Identity></PublicIdentity>`}, "001", "01")
	if err != nil || len(ids) != 1 || !ids[0].Barred {
		t.Fatalf("BarringIndication true: %+v, %v", ids, err)
	}
}

// Without an iFC profile the S-CSCF gets no PublicIdentity, so Sh names none
// either (operator decision SH-6 Q88): no identities made up from the MSISDN.
func TestCxPublicIdentitiesWithoutTemplate(t *testing.T) {
	sub := &models.IMSSubscriber{MSISDN: "15550100"}
	ids, err := CxPublicIdentities(sub, nil, "001", "01")
	if err != nil || len(ids) != 0 {
		t.Fatalf("identities = %+v, %v; want none", ids, err)
	}
	if ifcs, err := CxInitialFilterCriteria(sub, nil, "001", "01"); err != nil || len(ifcs) != 0 {
		t.Fatalf("iFCs = %+v, %v; want none", ifcs, err)
	}
}

func TestCxPublicIdentitiesBadTemplate(t *testing.T) {
	sub := &models.IMSSubscriber{MSISDN: "15550100"}
	if _, err := CxPublicIdentities(sub, &models.IFCProfile{XMLData: "<PublicIdentity><Identity>"}, "001", "01"); err == nil {
		t.Fatal("no error for a template that does not parse")
	}
}

// CxInitialFilterCriteria returns the iFCs of the ServiceProfile verbatim,
// with their ServerName; PublicIdentity elements are not iFCs.
func TestCxInitialFilterCriteria(t *testing.T) {
	imsi := "001010000000001"
	sub := &models.IMSSubscriber{MSISDN: "15550100", IMSI: &imsi}
	ifcs, err := CxInitialFilterCriteria(sub, &models.IFCProfile{XMLData: testTemplate}, "001", "01")
	if err != nil {
		t.Fatal(err)
	}
	want := `<InitialFilterCriteria>
    <Priority>10</Priority>
    <ApplicationServer><ServerName>sip:as.example.invalid</ServerName><DefaultHandling>0</DefaultHandling></ApplicationServer>
</InitialFilterCriteria>`
	if len(ifcs) != 1 || ifcs[0].ServerName != "sip:as.example.invalid" || ifcs[0].XML != want {
		t.Fatalf("iFCs %+v", ifcs)
	}
	if _, err := CxInitialFilterCriteria(sub, &models.IFCProfile{XMLData: "<InitialFilterCriteria>"}, "001", "01"); err == nil {
		t.Fatal("no error for a template that does not parse")
	}
}

func TestShIMSUserState(t *testing.T) {
	scscf := "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060"
	empty := ""
	yes, no := true, false
	reg, unreg, notReg := models.IMSRegStateRegistered, models.IMSRegStateUnregistered, models.IMSRegStateNotRegistered
	for _, tc := range []struct {
		name    string
		scscf   *string
		state   *int
		pending *bool
		want    int
	}{
		// TS 29.328 §7.6.3 / tIMSUserState: 0 NOT_REGISTERED, 1 REGISTERED,
		// 2 REGISTERED_UNREG_SERVICES, 3 AUTHENTICATION_PENDING, in this
		// order of precedence.
		{"registered", &scscf, &reg, nil, 1},
		{"registered, authentication pending", &scscf, &reg, &yes, 1},
		{"unregistered", &scscf, &unreg, &yes, 2},
		{"not registered, authentication pending", nil, &notReg, &yes, 3},
		{"not registered", nil, &notReg, &no, 0},
		// Rows without a stored state: an S-CSCF name means registered.
		{"no state, S-CSCF stored", &scscf, nil, nil, 1},
		{"no state, no S-CSCF", nil, nil, nil, 0},
		{"no state, empty S-CSCF", &empty, nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := &models.IMSSubscriber{MSISDN: "15551234567", SCSCF: tc.scscf, SCSCFRegState: tc.state, SCSCFAuthPending: tc.pending}
			if got := ShIMSUserState(sub); got != tc.want {
				t.Fatalf("state %d, want %d", got, tc.want)
			}
		})
	}
	if got := ShDataIMSUserState(3); got != `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><Sh-IMS-Data><IMSUserState>3</IMSUserState></Sh-IMS-Data></Sh-Data>` {
		t.Fatalf("Sh-Data %s", got)
	}
}

// TS 29.228 Annex E, table E.2: IMSSubscription is PrivateID, ServiceProfile
// (1 to n), Extension (0 to 1) holding the IMSI.
func TestBuildCxUserDataIMSIExtension(t *testing.T) {
	imsi := "311435000070570"
	sub := &models.IMSSubscriber{MSISDN: "16752012832", IMSI: &imsi}
	doc := BuildCxUserData(sub, &models.IFCProfile{XMLData: "<InitialFilterCriteria><Priority>1</Priority></InitialFilterCriteria>"}, "311", "435")

	var x struct {
		XMLName  xml.Name
		Children []struct {
			XMLName xml.Name
			IMSI    string `xml:"IMSI"`
		} `xml:",any"`
	}
	if err := xml.Unmarshal([]byte(doc), &x); err != nil {
		t.Fatalf("user data does not parse: %v\n%s", err, doc)
	}
	var order []string
	for _, c := range x.Children {
		order = append(order, c.XMLName.Local)
	}
	if want := []string{"PrivateID", "ServiceProfile", "Extension"}; strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("IMSSubscription children = %v, want %v", order, want)
	}
	if got := x.Children[2].IMSI; got != imsi {
		t.Fatalf("Extension/IMSI = %q, want %q", got, imsi)
	}

	noIMSI := BuildCxUserData(&models.IMSSubscriber{MSISDN: "16752012832"}, nil, "311", "435")
	if strings.Contains(noIMSI, "<Extension>") {
		t.Fatalf("Extension present without an IMSI:\n%s", noIMSI)
	}
}

// {display_name} is the DisplayName of the public identities (TS 29.228 Annex
// B.2.1): escaped, empty without a name, and never read as a placeholder.
func TestBuildCxUserDataDisplayName(t *testing.T) {
	ifc := &models.IFCProfile{XMLData: `<!-- Variables: {display_name}--><PublicIdentity><Identity>tel:+{msisdn}</Identity><Extension><Extension>` +
		`<DisplayName>{display_name}</DisplayName></Extension></Extension></PublicIdentity>`}
	imsi := "001010000000001"
	for _, name := range []string{"", "Test Name", `A&B <"O'Neil">`, "{imsi}{msisdn}", "A--B-"} {
		sub := &models.IMSSubscriber{IMSI: &imsi, MSISDN: "15551234567"}
		if name != "" {
			sub.DisplayName = &name
		}
		var p struct {
			Name *string `xml:"ServiceProfile>PublicIdentity>Extension>Extension>DisplayName"`
		}
		doc := BuildCxUserData(sub, ifc, "001", "01")
		if err := xml.Unmarshal([]byte(doc), &p); err != nil {
			t.Fatalf("%q: %v\n%s", name, err, doc)
		}
		if p.Name == nil || *p.Name != name {
			t.Errorf("DisplayName = %v, want %q\n%s", p.Name, name, doc)
		}
	}
}
