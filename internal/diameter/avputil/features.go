package avputil

import (
	"sort"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// DiameterErrorFeatureUnsupported is DIAMETER_ERROR_FEATURE_UNSUPPORTED
// (TS 29.229 §6.2.2.11).
const DiameterErrorFeatureUnsupported = uint32(5011)

// Features is a node's supported features: the Feature-List of each 3GPP
// Feature-List-ID (TS 29.229 §6.3.29-§6.3.31).
type Features map[uint32]uint32

// featureList is one Supported-Features AVP of a message.
type featureList struct {
	vendor, id, list uint32
	haveVendor       bool
	mandatory        bool
}

func featureLists(msg *diam.Message) []featureList {
	var out []featureList
	for _, a := range msg.AVP {
		if a.Code != avp.SupportedFeatures {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		f := featureList{mandatory: a.Flags&avp.Mbit != 0}
		for _, c := range g.AVP {
			var v uint32
			switch d := c.Data.(type) {
			case datatype.Unsigned32:
				v = uint32(d)
			case datatype.Enumerated:
				v = uint32(d)
			default:
				continue
			}
			switch c.Code {
			case avp.VendorID:
				f.vendor, f.haveVendor = v, true
			case avp.FeatureListID:
				f.id = v
			case avp.FeatureList:
				f.list = v
			}
		}
		out = append(out, f)
	}
	return out
}

// OfferedFeatureList returns the Feature-List of Feature-List-ID id that a
// request offers, 'M' bit set or not. Supported-Features without a Vendor-Id
// is read as 3GPP's.
func OfferedFeatureList(msg *diam.Message, id uint32) uint32 {
	var bits uint32
	for _, f := range featureLists(msg) {
		if (!f.haveVendor || f.vendor == Vendor3GPP) && f.id == id {
			bits |= f.list
		}
	}
	return bits
}

// UnsupportedFeatures applies TS 29.229 §7.2.1: "If it does not support all
// the features indicated in the Supported-Features AVPs with the 'M' bit
// set, it shall return the answer application message with the
// Experimental-Result-Code AVP set to DIAMETER_ERROR_FEATURE_UNSUPPORTED".
// Features of another vendor are not supported.
func UnsupportedFeatures(msg *diam.Message, ours Features) bool {
	for _, f := range featureLists(msg) {
		if !f.mandatory || f.list == 0 {
			continue
		}
		if f.haveVendor && f.vendor != Vendor3GPP {
			return true
		}
		if f.list&^ours[f.id] != 0 {
			return true
		}
	}
	return false
}

// HasSupportedFeatures reports whether msg already has a Supported-Features
// AVP.
func HasSupportedFeatures(msg *diam.Message) bool {
	for _, a := range msg.AVP {
		if a.Code == avp.SupportedFeatures {
			return true
		}
	}
	return false
}

// AddSupportedFeatures adds to an answer one Supported-Features AVP per
// feature list in ours, by Feature-List-ID: TS 29.229 §7.2.1, "the answer
// application message shall include Supported-Features AVPs identifying the
// complete set of features that it supports", and "within an answer
// application message the AVP shall never have the 'M' bit set".
func AddSupportedFeatures(ans *diam.Message, ours Features) {
	ids := make([]uint32, 0, len(ours))
	for id, list := range ours {
		if list != 0 {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		ans.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
			diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(id)),
			diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(ours[id])),
		}})
	}
}

// FeatureUnsupportedAnswer is the answer of TS 29.229 §7.2.1 to a request
// that requires an unsupported feature: Experimental-Result-Code
// DIAMETER_ERROR_FEATURE_UNSUPPORTED, "and it shall include also
// Supported-Features AVPs containing lists of all features that it
// supports".
func FeatureUnsupportedAnswer(req *diam.Message, originHost, originRealm string, ours Features) *diam.Message {
	var sessionID datatype.UTF8String
	if a, err := req.FindAVP(avp.SessionID, 0); err == nil && a != nil {
		if s, ok := a.Data.(datatype.UTF8String); ok {
			sessionID = s
		}
	}
	ans := ConstructFailureAnswer(req, sessionID, originHost, originRealm, DiameterErrorFeatureUnsupported)
	AddSupportedFeatures(ans, ours)
	return ans
}

// HandlerFunc is a Diameter request handler.
type HandlerFunc func(diam.Conn, *diam.Message) (*diam.Message, error)

// WithFeatures runs f under TS 29.229 §7.2.1: a request requiring a feature
// not in ours gets FeatureUnsupportedAnswer; any other answer f returns gets
// the Supported-Features of ours, unless f added them.
func WithFeatures(conn diam.Conn, req *diam.Message, originHost, originRealm string, ours Features, f HandlerFunc) (*diam.Message, error) {
	if UnsupportedFeatures(req, ours) {
		return FeatureUnsupportedAnswer(req, originHost, originRealm, ours), nil
	}
	// TS 29.229 §7.2: "An answer application message shall always indicate in
	// the Supported-Features AVPs the complete set of features supported", so
	// also the answer to a request whose handler panicked.
	ans, err := CallHandler(conn, req, originHost, originRealm, f)
	if ans != nil && !HasSupportedFeatures(ans) {
		AddSupportedFeatures(ans, ours)
	}
	return ans, err
}
