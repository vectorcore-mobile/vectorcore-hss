package ims

import (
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
	for _, tc := range []struct {
		name  string
		scscf *string
		want  string
	}{
		// TS 29.328 tIMSUserState: 0 NOT_REGISTERED, 1 REGISTERED.
		{"registered", &scscf, "<IMSUserState>1</IMSUserState>"},
		{"no S-CSCF", nil, "<IMSUserState>0</IMSUserState>"},
		{"empty S-CSCF", &empty, "<IMSUserState>0</IMSUserState>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := &models.IMSSubscriber{MSISDN: "15551234567", SCSCF: tc.scscf}
			if got := BuildShUserData(sub, nil, "001", "01"); !strings.Contains(got, tc.want) {
				t.Fatalf("Sh-Data missing %s: %s", tc.want, got)
			}
		})
	}
}
