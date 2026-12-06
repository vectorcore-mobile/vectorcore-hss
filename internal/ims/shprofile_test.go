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

func TestBuildShUserDataPadsTwoDigitMNCInDomainAndIFCTemplate(t *testing.T) {
	imsi := "999990000000001"
	sub := &models.IMSSubscriber{
		IMSI:   &imsi,
		MSISDN: "15551234567",
	}
	ifc := &models.IFCProfile{
		XMLData: `<InitialFilterCriteria><ApplicationServer><ServerName>sip:tas.ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org</ServerName></ApplicationServer></InitialFilterCriteria>`,
	}

	got := BuildShUserData(sub, ifc, "999", "99")

	if !strings.Contains(got, "<IMSPrivateUserIdentity>999990000000001@ims.mnc099.mcc999.3gppnetwork.org</IMSPrivateUserIdentity>") {
		t.Fatalf("private identity did not use padded MNC: %s", got)
	}
	if !strings.Contains(got, "sip:15551234567@ims.mnc099.mcc999.3gppnetwork.org") {
		t.Fatalf("public identity did not use padded MNC: %s", got)
	}
	if !strings.Contains(got, "sip:tas.ims.mnc099.mcc999.3gppnetwork.org") {
		t.Fatalf("IFC template did not use padded MNC: %s", got)
	}
}

func TestBuildShUserDataIMSUserState(t *testing.T) {
	scscf := "sip:scscf.ims.mnc001.mcc001.3gppnetwork.org:6060"
	empty := ""
	reg, unreg, notReg := models.IMSRegStateRegistered, models.IMSRegStateUnregistered, models.IMSRegStateNotRegistered
	for _, tc := range []struct {
		name  string
		scscf *string
		state *int
		want  string
	}{
		// TS 29.328 tIMSUserState: 0 NOT_REGISTERED, 1 REGISTERED,
		// 2 REGISTERED_UNREG_SERVICES.
		{"registered", &scscf, &reg, "<IMSUserState>1</IMSUserState>"},
		{"unregistered", &scscf, &unreg, "<IMSUserState>2</IMSUserState>"},
		{"not registered", nil, &notReg, "<IMSUserState>0</IMSUserState>"},
		// Rows without a stored state: an S-CSCF name means registered.
		{"no state, S-CSCF stored", &scscf, nil, "<IMSUserState>1</IMSUserState>"},
		{"no state, no S-CSCF", nil, nil, "<IMSUserState>0</IMSUserState>"},
		{"no state, empty S-CSCF", &empty, nil, "<IMSUserState>0</IMSUserState>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := &models.IMSSubscriber{MSISDN: "15551234567", SCSCF: tc.scscf, SCSCFRegState: tc.state}
			if got := BuildShUserData(sub, nil, "001", "01"); !strings.Contains(got, tc.want) {
				t.Fatalf("Sh-Data missing %s: %s", tc.want, got)
			}
		})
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
