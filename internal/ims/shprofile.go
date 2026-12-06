package ims

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// IMSUserState values in Sh-Data XML (TS 29.328 §7.6.3, tIMSUserState).
const (
	IMSUserStateNotRegistered           = 0
	IMSUserStateRegistered              = 1
	IMSUserStateRegisteredUnregServices = 2
	IMSUserStateAuthenticationPending   = 3
)

func escapeXML(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

// BuildCxUserData generates the 3GPP Cx User-Data XML document (IMSSubscription,
// 3GPP TS 29.228 Annex D) for use in SAA Server-Assignment-Answer responses.
// The IFC profile xml_data (PublicIdentity blocks + InitialFilterCriteria) is
// embedded inside the ServiceProfile element.
func BuildCxUserData(sub *models.IMSSubscriber, ifc *models.IFCProfile, mcc, mnc string) string {
	imsi := ""
	if sub.IMSI != nil {
		imsi = *sub.IMSI
	}
	normalizedMNC := NormalizeMNC(mnc)
	domain := imsDomain(mcc, mnc)
	privateID := fmt.Sprintf("%s@%s", imsi, domain)

	ifcContent := ""
	if ifc != nil {
		ifcContent = ifc.XMLData
		ifcContent = strings.ReplaceAll(ifcContent, "{msisdn}", sub.MSISDN)
		ifcContent = strings.ReplaceAll(ifcContent, "{mcc}", mcc)
		ifcContent = strings.ReplaceAll(ifcContent, "{mnc}", normalizedMNC)
		if sub.IMSI != nil {
			ifcContent = strings.ReplaceAll(ifcContent, "{imsi}", *sub.IMSI)
		}
	}

	// TS 29.228 Annex E: IMSSubscription is PrivateID, ServiceProfile (1 to
	// n), then Extension (tIMSSubscriptionExtension) holding the IMSI (tIMSI,
	// TS 23.003 syntax). The S-CSCF puts it in Restoration-Info for
	// PCRF-based P-CSCF restoration (TS 24.229 §5.4.3.3, TS 23.380 §5.5.2).
	ext := ""
	if imsi != "" {
		ext = fmt.Sprintf("\n  <Extension>\n    <IMSI>%s</IMSI>\n  </Extension>", escapeXML(imsi))
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<IMSSubscription>
  <PrivateID>%s</PrivateID>
  <ServiceProfile>
    %s
  </ServiceProfile>%s
</IMSSubscription>`,
		escapeXML(privateID),
		ifcContent,
		ext,
	)
}

// BuildShUserData generates the 3GPP Sh User-Data XML document (3GPP TS 29.328)
// for an IMS subscriber. If ifc is non-nil its XMLData is embedded inside the
// ServiceProfile element as the Initial Filter Criteria content.
func BuildShUserData(sub *models.IMSSubscriber, ifc *models.IFCProfile, mcc, mnc string) string {
	// TS 29.328 §7.6.3 / Annex tIMSUserState from the Cx registration state
	// (TS 29.228 §6.1.2.1). Cx "unregistered" ("registered as a consequence
	// of an originating or terminating request or there is an S-CSCF keeping
	// the user profile stored") maps to REGISTERED_UNREG_SERVICES, which
	// ShDataType_Rel17.xsd defines as "Registered, with services for
	// unregistered"; TS 29.328 states no mapping, this is the closest match.
	// OPEN: AUTHENTICATION_PENDING needs an authentication pending flag,
	// which this HSS does not keep.
	userState := IMSUserStateNotRegistered
	switch sub.RegState() {
	case models.IMSRegStateRegistered:
		userState = IMSUserStateRegistered
	case models.IMSRegStateUnregistered:
		userState = IMSUserStateRegisteredUnregServices
	}

	imsi := ""
	if sub.IMSI != nil {
		imsi = *sub.IMSI
	}

	normalizedMNC := NormalizeMNC(mnc)
	domain := imsDomain(mcc, mnc)
	privateIdentity := fmt.Sprintf("%s@%s", imsi, domain)

	// Public identities for the subscriber's MSISDN: TEL URI + SIP URI.
	tel := fmt.Sprintf("tel:%s", sub.MSISDN)
	sip := fmt.Sprintf("sip:%s@%s", sub.MSISDN, domain)

	pubIDElems := fmt.Sprintf("    <IMSPublicIdentity>%s</IMSPublicIdentity>\n    <IMSPublicIdentity>%s</IMSPublicIdentity>\n",
		escapeXML(tel), escapeXML(sip))

	pubIDBlocks := fmt.Sprintf(`      <PublicIdentity>
        <BarringIndication>0</BarringIndication>
        <Identity>%s</Identity>
      </PublicIdentity>
      <PublicIdentity>
        <BarringIndication>0</BarringIndication>
        <Identity>%s</Identity>
      </PublicIdentity>
`, escapeXML(tel), escapeXML(sip))

	ifcContent := ""
	if ifc != nil {
		ifcContent = ifc.XMLData
		ifcContent = strings.ReplaceAll(ifcContent, "{msisdn}", sub.MSISDN)
		ifcContent = strings.ReplaceAll(ifcContent, "{mcc}", mcc)
		ifcContent = strings.ReplaceAll(ifcContent, "{mnc}", normalizedMNC)
		if sub.IMSI != nil {
			ifcContent = strings.ReplaceAll(ifcContent, "{imsi}", *sub.IMSI)
		}
	}

	scscfName := ""
	if sub.SCSCF != nil {
		scscfName = *sub.SCSCF
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<Sh-Data xmlns="urn:3gpp:ns:pss:shDataType:7.0">
  <PublicIdentifiers>
%s    <MSISDN>%s</MSISDN>
  </PublicIdentifiers>
  <IMSUserState>%d</IMSUserState>
  <ShIMSData>
    <IMSPrivateUserIdentity>%s</IMSPrivateUserIdentity>
    <SCSCFName>%s</SCSCFName>
    <ServiceProfile>
%s      %s
    </ServiceProfile>
  </ShIMSData>
</Sh-Data>`,
		pubIDElems,
		escapeXML(sub.MSISDN),
		userState,
		escapeXML(privateIdentity),
		escapeXML(scscfName),
		pubIDBlocks,
		ifcContent,
	)
}
