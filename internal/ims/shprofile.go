package ims

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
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
		// TS 29.228 Annex B.2.1: "The attribute DisplayName allows a name to
		// be associated with a Public Identity." The iFC profile holds the
		// element (Annex E, tPublicIdentityExtension2, before
		// AliasIdentityGroupID). Without a name it is empty, which
		// tDisplayName allows (CxDataType XSD: minLength 0). Free text, so it
		// is escaped, and replaced last so that a name is never itself read
		// as a placeholder. "-" is written as a character reference: the
		// template may name the placeholder in a comment, where "--" is not
		// well-formed XML.
		name := ""
		if sub.DisplayName != nil {
			name = *sub.DisplayName
		}
		ifcContent = strings.ReplaceAll(ifcContent, "{display_name}", strings.ReplaceAll(escapeXML(name), "-", "&#45;"))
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

// Sh-Data documents (TS 29.328 §7.6, Annex D, ShDataType_Rel17.xsd). The
// schema has no target namespace, so Sh-Data has no xmlns. TS 29.328
// §6.1.1.1 step 5: the HSS includes "the data pertinent to the requested
// Data Reference": each builder writes only the element of one Data
// Reference, at its place in tSh-Data (HSS-29).
const shDataOpen = `<?xml version="1.0" encoding="UTF-8"?><Sh-Data>`
const shDataClose = `</Sh-Data>`

// ShDataDocument is an Sh-Data document holding the given elements, which the
// caller passes in tSh-Data order (PublicIdentifiers, RepositoryData,
// Sh-IMS-Data, ..., Extension).
func ShDataDocument(elements ...string) string {
	return shDataOpen + strings.Join(elements, "") + shDataClose
}

// ShPublicIdentityElement writes one element of type tPublicIdentity: its
// IMSPublicIdentity elements, then its MSISDN elements (the XSD sequence).
// name is PublicIdentifiers (§7.6.2, §7.6.9) or, in Sh-Data/Extension, one
// of RegisteredIdentities, ImplicitIdentities, AllIdentities and
// AliasIdentities (Annex C.1). No identities write the empty element, the
// form of "Unavailable Public Identifiers" (§6.1.1.1 step 5). No
// IdentityType: "If IdentityType attribute is not present, it is assumed to
// be a distinct Public User Identity" (Annex C.2).
func ShPublicIdentityElement(name string, publics, msisdns []string) string {
	var b strings.Builder
	b.WriteString(`<` + name + `>`)
	for _, id := range publics {
		b.WriteString(`<IMSPublicIdentity>` + escapeXML(id) + `</IMSPublicIdentity>`)
	}
	for _, m := range msisdns {
		b.WriteString(`<MSISDN>` + escapeXML(m) + `</MSISDN>`)
	}
	b.WriteString(`</` + name + `>`)
	return b.String()
}

// ShIMSData is the Sh-IMS-Data element (tShIMSData): SCSCFName, IFCs and
// IMSUserState in the XSD order. A nil SCSCFName or IMSUserState, or
// WithIFCs false, leaves that element out; an empty SCSCFName or IFCs writes
// the empty element, the form of unavailable data (§6.1.1.1 step 5: "An
// unavailable S-CSCF name shall be indicated with empty SCSCFName element";
// "If all iFCs for the user that are relevant for the AS are unavailable it
// shall be indicated with empty IFCs element").
type ShIMSData struct {
	SCSCFName    *string
	WithIFCs     bool
	IFCs         []InitialFilterCriteria
	IMSUserState *int
}

// XML writes the element.
func (d ShIMSData) XML() string {
	var b strings.Builder
	b.WriteString(`<Sh-IMS-Data>`)
	if d.SCSCFName != nil {
		b.WriteString(`<SCSCFName>` + escapeXML(*d.SCSCFName) + `</SCSCFName>`)
	}
	if d.WithIFCs {
		// tIFCs; tInitialFilterCriteria is the structure of TS 29.228.
		b.WriteString(`<IFCs>`)
		for _, f := range d.IFCs {
			b.WriteString(f.XML)
		}
		b.WriteString(`</IFCs>`)
	}
	if d.IMSUserState != nil {
		fmt.Fprintf(&b, `<IMSUserState>%d</IMSUserState>`, *d.IMSUserState)
	}
	b.WriteString(`</Sh-IMS-Data>`)
	return b.String()
}

// ShDataPublicIdentifiers is Data-Reference 10 (IMSPublicIdentity, §7.6.2):
// tSh-Data/PublicIdentifiers with one IMSPublicIdentity per identity.
func ShDataPublicIdentifiers(publics []string) string {
	return ShDataDocument(ShPublicIdentityElement("PublicIdentifiers", publics, nil))
}

// ShDataMSISDN is Data-Reference 17 (MSISDN, §7.6.9): tSh-Data/
// PublicIdentifiers/MSISDN.
func ShDataMSISDN(msisdn string) string {
	return ShDataDocument(ShPublicIdentityElement("PublicIdentifiers", nil, []string{msisdn}))
}

// ShDataIMSUserState is Data-Reference 11 (IMSUserState, §7.6.3):
// tSh-Data/Sh-IMS-Data/IMSUserState.
func ShDataIMSUserState(state int) string {
	return ShDataDocument(ShIMSData{IMSUserState: &state}.XML())
}

// ShDataSCSCFName is Data-Reference 12 (S-CSCFName, §7.6.4):
// tSh-Data/Sh-IMS-Data/SCSCFName.
func ShDataSCSCFName(name string) string {
	return ShDataDocument(ShIMSData{SCSCFName: &name}.XML())
}

// ShDataIFCs is Data-Reference 13 (InitialFilterCriteria, §7.6.5):
// tSh-Data/Sh-IMS-Data/IFCs with the InitialFilterCriteria elements as given.
func ShDataIFCs(ifcs []InitialFilterCriteria) string {
	return ShDataDocument(ShIMSData{WithIFCs: true, IFCs: ifcs}.XML())
}

// ShIMSUserState is the IMS User State of sub (TS 29.328 §7.6.3) from the Cx
// state (TS 29.228 §6.1.2.1) and the authentication pending flag (TS 29.228
// §3), in the order of §7.6.3: REGISTERED; else REGISTERED_UNREG_SERVICES;
// else AUTHENTICATION_PENDING ("in the process of being authenticated");
// else NOT_REGISTERED. Cx "unregistered" ("registered as a consequence of an
// originating or terminating request or there is an S-CSCF keeping the user
// profile stored") maps to REGISTERED_UNREG_SERVICES, which
// ShDataType_Rel17.xsd defines as "Registered, with services for
// unregistered"; TS 29.328 states no mapping, this is the closest match.
func ShIMSUserState(sub *models.IMSSubscriber) int {
	switch sub.RegState() {
	case models.IMSRegStateRegistered:
		return IMSUserStateRegistered
	case models.IMSRegStateUnregistered:
		return IMSUserStateRegisteredUnregServices
	}
	if sub.SCSCFAuthPending != nil && *sub.SCSCFAuthPending {
		return IMSUserStateAuthenticationPending
	}
	return IMSUserStateNotRegistered
}

// InitialFilterCriteria is one InitialFilterCriteria element of the Cx user
// profile: the element as rendered (XML) and its ApplicationServer
// ServerName.
type InitialFilterCriteria struct {
	ServerName string
	XML        string
}

// CxInitialFilterCriteria returns the InitialFilterCriteria of the user
// profile BuildCxUserData sends the S-CSCF (IMSSubscription/ServiceProfile/
// InitialFilterCriteria, TS 29.228 Annex B), in their order there; none
// without an iFC profile. The profile has one ServiceProfile, which all the
// subscriber's Public Identities share, so these are the iFCs of the
// identity in the request (TS 29.328 Annex C.3).
func CxInitialFilterCriteria(sub *models.IMSSubscriber, ifc *models.IFCProfile, mcc, mnc string) ([]InitialFilterCriteria, error) {
	if ifc == nil {
		return nil, nil
	}
	doc := BuildCxUserData(sub, ifc, mcc, mnc)
	d := xml.NewDecoder(strings.NewReader(doc))
	var out []InitialFilterCriteria
	depth := 0
	for {
		start := d.InputOffset()
		tok, err := d.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("parse user profile: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			// IMSSubscription (1) / ServiceProfile (2) / InitialFilterCriteria (3).
			if depth != 3 || t.Name.Local != "InitialFilterCriteria" {
				continue
			}
			if err := d.Skip(); err != nil {
				return nil, fmt.Errorf("parse user profile: %w", err)
			}
			depth--
			raw := doc[start:d.InputOffset()]
			var f struct {
				ServerName string `xml:"ApplicationServer>ServerName"`
			}
			if err := xml.Unmarshal([]byte(raw), &f); err != nil {
				return nil, fmt.Errorf("parse user profile: %w", err)
			}
			out = append(out, InitialFilterCriteria{ServerName: strings.TrimSpace(f.ServerName), XML: raw})
		case xml.EndElement:
			depth--
		}
	}
}
