package sh

import (
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

// errUserDataNotRecognized: the User-Data of a PUR is not one repository data
// instance as ShDataType_Rel17.xsd lays it out. Answered with
// DIAMETER_ERROR_USER_DATA_NOT_RECOGNIZED (5100): our choice, TS 29.329
// §6.2.2.1 words the code for data "received by the AS" and no clause ties a
// code to this PUR case (operator, Q93, Q107, Q108).
var errUserDataNotRecognized = errors.New("User-Data is not one RepositoryData instance")

// repositoryUpdate is the RepositoryData of an Sh-Update (TS 29.328 §6.1.2.1:
// "the keys to determine the updated data are part of the information
// element Data ... Service-Indication and Sequence-Number are also sent as
// part of the information element Data").
type repositoryUpdate struct {
	ServiceIndication string
	SequenceNumber    int
	// ServiceData is the content of the ServiceData element as sent, or nil
	// when the element is absent (a removal, §6.1.2.1 step 6).
	ServiceData *string
}

// xmlNode is one element with its raw content, its text and its child
// elements.
type xmlNode struct {
	XMLName  xml.Name
	Attrs    []xml.Attr `xml:",any,attr"`
	Inner    string     `xml:",innerxml"`
	Text     string     `xml:",chardata"`
	Children []xmlNode  `xml:",any"`
}

// parseRepositoryUpdate reads a PUR's User-Data for Data-Reference
// RepositoryData. Per ShDataType_Rel17.xsd (TS 29.328 Annex D, no target
// namespace):
//
//   - the document element is Sh-Data (tSh-Data) and holds exactly one
//     RepositoryData and nothing else: several instances need Update-Eff
//     (TS 29.329 table 7.1.1 bit 1, not supported; Q107); none, or data of
//     another Data-Reference, is not an update of repository data (Q108);
//   - RepositoryData (tTransparentData) is ServiceIndication (tString),
//     SequenceNumber (tSequenceNumber, xs:int 0..65535), ServiceData
//     (optional), Extension (optional), then elements of other namespaces;
//   - ServiceData (tServiceData, one xs:any) holds one well-formed element
//     (Q93) and no text.
//
// The content is otherwise not checked: TS 29.364 §4, service data is
// "understood syntactically but not semantically by the HSS".
func parseRepositoryUpdate(raw []byte) (*repositoryUpdate, error) {
	var root xmlNode
	if err := xml.Unmarshal(raw, &root); err != nil {
		return nil, errUserDataNotRecognized
	}
	if !isElement(root, "Sh-Data") || !blank(root.Text) || len(root.Children) != 1 || !isElement(root.Children[0], "RepositoryData") {
		return nil, errUserDataNotRecognized
	}
	rd := root.Children[0]
	if !blank(rd.Text) || len(rd.Children) < 2 {
		return nil, errUserDataNotRecognized
	}
	si, seq := rd.Children[0], rd.Children[1]
	if !isElement(si, "ServiceIndication") || len(si.Children) != 0 ||
		!isElement(seq, "SequenceNumber") || len(seq.Children) != 0 {
		return nil, errUserDataNotRecognized
	}
	// xs:int: whitespace collapsed, decimal digits with an optional sign.
	n, err := strconv.Atoi(strings.TrimSpace(seq.Text))
	if err != nil || n < 0 || n > 65535 {
		return nil, errUserDataNotRecognized
	}
	up := &repositoryUpdate{ServiceIndication: si.Text, SequenceNumber: n}
	rest := rd.Children[2:]
	if len(rest) > 0 && isElement(rest[0], "ServiceData") {
		sd := rest[0]
		if len(sd.Children) != 1 || !blank(sd.Text) || !standaloneWellFormed(sd.Inner) {
			return nil, errUserDataNotRecognized
		}
		inner := sd.Inner
		up.ServiceData = &inner
		rest = rest[1:]
	}
	if len(rest) > 0 && isElement(rest[0], "Extension") {
		rest = rest[1:]
	}
	for _, other := range rest {
		// xs:any namespace="##other": only elements of another namespace.
		if other.XMLName.Space == "" {
			return nil, errUserDataNotRecognized
		}
	}
	return up, nil
}

func isElement(n xmlNode, local string) bool {
	return n.XMLName.Space == "" && n.XMLName.Local == local
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

// standaloneWellFormed reports whether the ServiceData content is well-formed
// on its own: it is stored and later sent as it is, so a namespace prefix it
// uses must be declared inside it, not on Sh-Data or RepositoryData.
func standaloneWellFormed(content string) bool {
	d := xml.NewDecoder(strings.NewReader(content))
	d.Strict = true
	var scopes []map[string]bool
	declared := func(prefix string) bool {
		if prefix == "" || prefix == "xml" || prefix == "xmlns" {
			return true
		}
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][prefix] {
				return true
			}
		}
		return false
	}
	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			return len(scopes) == 0
		}
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			scope := map[string]bool{}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" {
					scope[a.Name.Local] = true
				}
			}
			scopes = append(scopes, scope)
			if !declared(t.Name.Space) {
				return false
			}
			for _, a := range t.Attr {
				if a.Name.Space != "xmlns" && !declared(a.Name.Space) {
					return false
				}
			}
		case xml.EndElement:
			if len(scopes) == 0 {
				return false
			}
			scopes = scopes[:len(scopes)-1]
		}
	}
}
