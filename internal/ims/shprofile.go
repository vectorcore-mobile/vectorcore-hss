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

// PublicIdentity is one PublicIdentity of the Cx user profile (TS 29.228
// Annex B.2.1): the identity and whether it is barred.
type PublicIdentity struct {
	Identity string
	// Barred is BarringIndication TRUE. "If it is absent, or if it is
	// present and set to FALSE, the S-CSCF shall not restrict the use of
	// that public user identity" (TS 29.228 Annex B.2.1); tBool is
	// xs:boolean, so "1" and "true" are TRUE.
	Barred bool
}

// CxPublicIdentities returns the public identities of the user profile that
// BuildCxUserData sends the S-CSCF for sub and ifc, in their order there. Sh
// reads them from the same rendered document so that an AS is told the
// identities the S-CSCF has. None without an iFC profile (BuildCxUserData
// then has no PublicIdentity either).
func CxPublicIdentities(sub *models.IMSSubscriber, ifc *models.IFCProfile, mcc, mnc string) ([]PublicIdentity, error) {
	if ifc == nil {
		return nil, nil
	}
	var p struct {
		ServiceProfiles []struct {
			Publics []struct {
				Barring  string `xml:"BarringIndication"`
				Identity string `xml:"Identity"`
			} `xml:"PublicIdentity"`
		} `xml:"ServiceProfile"`
	}
	if err := xml.Unmarshal([]byte(BuildCxUserData(sub, ifc, mcc, mnc)), &p); err != nil {
		return nil, fmt.Errorf("parse user profile: %w", err)
	}
	var out []PublicIdentity
	for _, sp := range p.ServiceProfiles {
		for _, pi := range sp.Publics {
			id := strings.TrimSpace(pi.Identity)
			if id == "" {
				continue
			}
			b := strings.TrimSpace(pi.Barring)
			out = append(out, PublicIdentity{Identity: id, Barred: b == "1" || b == "true"})
		}
	}
	return out, nil
}

// NonBarred returns the identities that are not barred: TS 29.328 §7.6.2
// returns "all non-barred IMS Public Identities" for every Identity-Set.
func NonBarred(ids []PublicIdentity) []string {
	var out []string
	for _, id := range ids {
		if !id.Barred {
			out = append(out, id.Identity)
		}
	}
	return out
}

// BuildShUserData generates the 3GPP Sh User-Data XML document (3GPP TS 29.328)
// for an IMS subscriber. publics are the IMS Public Identities for
// PublicIdentifiers (TS 29.328 §7.6.2). identities are the subscriber's
// PublicIdentity elements for the ServiceProfile, used when ifc is nil. If
// ifc is non-nil (Data-Reference 13) the rendered template is embedded in the
// ServiceProfile element as it is, its PublicIdentity elements with it.
//
// OPEN (HSS-29): this layout does not follow ShDataType_Rel17.xsd.
func BuildShUserData(sub *models.IMSSubscriber, ifc *models.IFCProfile, publics []string, identities []PublicIdentity, mcc, mnc string) string {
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

	// TS 29.328 §7.6.2: the IMS Public Identities from the user profile the
	// S-CSCF gets (CxPublicIdentities), not identities made up from the
	// MSISDN; none when the profile has none.
	var pubIDElems strings.Builder
	for _, id := range publics {
		fmt.Fprintf(&pubIDElems, "    <IMSPublicIdentity>%s</IMSPublicIdentity>\n", escapeXML(id))
	}

	var pubIDBlocks strings.Builder
	if ifc == nil {
		for _, id := range identities {
			barring := 0
			if id.Barred {
				barring = 1
			}
			fmt.Fprintf(&pubIDBlocks, "      <PublicIdentity>\n        <BarringIndication>%d</BarringIndication>\n        <Identity>%s</Identity>\n      </PublicIdentity>\n",
				barring, escapeXML(id.Identity))
		}
	}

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
		pubIDElems.String(),
		escapeXML(sub.MSISDN),
		userState,
		escapeXML(privateIdentity),
		escapeXML(scscfName),
		pubIDBlocks.String(),
		ifcContent,
	)
}
