package avputil

import (
	"net"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// AVP codes from RFC 5447 / RFC 4004 (IETF, vendor 0).
const (
	avpMIP6AgentInfo       = uint32(486)
	avpMIPHomeAgentAddress = uint32(334)
	avpMIPHomeAgentHost    = uint32(348)
)

// MIP6AgentInfo is the PDN GW identity carried in MIP6-Agent-Info (RFC 5447
// §4.2.1): up to two MIP-Home-Agent-Address (one IPv4, one IPv6) and/or a
// MIP-Home-Agent-Host{Destination-Realm, Destination-Host}.
type MIP6AgentInfo struct {
	Host  string
	Realm string
	IPv4  net.IP
	IPv6  net.IP
}

// Empty reports whether no PGW host or address is present.
func (i MIP6AgentInfo) Empty() bool {
	return i.Host == "" && i.IPv4 == nil && i.IPv6 == nil
}

// FindMIP6AgentInfo returns the top-level MIP6-Agent-Info of msg. ok is false
// when the AVP is absent or names no PGW.
//
// The AVP tree is walked by code instead of struct-unmarshalled because the
// child AVPs (MIP-Home-Agent-Host in particular) are not defined in every
// application's dictionary; children that arrive undecoded are decoded here.
func FindMIP6AgentInfo(msg *diam.Message) (MIP6AgentInfo, bool) {
	for _, a := range msg.AVP {
		if a.Code == avpMIP6AgentInfo && a.VendorID == 0 {
			info := parseMIP6AgentInfo(a, msg.Header.ApplicationID)
			return info, !info.Empty()
		}
	}
	return MIP6AgentInfo{}, false
}

func parseMIP6AgentInfo(a *diam.AVP, appID uint32) MIP6AgentInfo {
	var info MIP6AgentInfo
	for _, c := range groupedChildren(a, appID) {
		switch {
		case c.Code == avpMIPHomeAgentAddress && c.VendorID == 0:
			ip := addressIP(c.Data)
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				if info.IPv4 == nil {
					info.IPv4 = v4
				}
			} else if info.IPv6 == nil {
				info.IPv6 = ip
			}
		case c.Code == avpMIPHomeAgentHost && c.VendorID == 0:
			for _, h := range groupedChildren(c, appID) {
				switch h.Code {
				case avp.DestinationHost:
					info.Host = identityString(h.Data)
				case avp.DestinationRealm:
					info.Realm = identityString(h.Data)
				}
			}
		}
	}
	return info
}

// groupedChildren returns the children of a grouped AVP, decoding them when
// the dictionary in use did not know the AVP was grouped.
func groupedChildren(a *diam.AVP, appID uint32) []*diam.AVP {
	switch d := a.Data.(type) {
	case *diam.GroupedAVP:
		return d.AVP
	case datatype.Grouped:
		if g, err := diam.DecodeGrouped(d, appID, dict.Default); err == nil {
			return g.AVP
		}
	case datatype.OctetString:
		if g, err := diam.DecodeGrouped(datatype.Grouped(d), appID, dict.Default); err == nil {
			return g.AVP
		}
	case datatype.Unknown:
		if g, err := diam.DecodeGrouped(datatype.Grouped(d), appID, dict.Default); err == nil {
			return g.AVP
		}
	}
	return nil
}

func addressIP(d datatype.Type) net.IP {
	switch v := d.(type) {
	case datatype.Address:
		return net.IP(v)
	case datatype.OctetString:
		return rawAddress([]byte(v))
	case datatype.Unknown:
		return rawAddress([]byte(v))
	}
	return nil
}

// rawAddress decodes an undecoded Address AVP payload: 2-byte address family
// (1 = IPv4, 2 = IPv6) followed by the address.
func rawAddress(b []byte) net.IP {
	if len(b) == 6 && b[0] == 0 && b[1] == 1 {
		return net.IP(b[2:])
	}
	if len(b) == 18 && b[0] == 0 && b[1] == 2 {
		return net.IP(b[2:])
	}
	return nil
}

func identityString(d datatype.Type) string {
	switch v := d.(type) {
	case datatype.DiameterIdentity:
		return strings.TrimSpace(string(v))
	case datatype.OctetString:
		return strings.TrimSpace(string(v))
	case datatype.UTF8String:
		return strings.TrimSpace(string(v))
	case datatype.Unknown:
		return strings.TrimSpace(string(v))
	}
	return ""
}

// MIP6AgentInfoFromModel converts a stored PGW identity. ok is false when the
// record names no PGW.
func MIP6AgentInfoFromModel(p *models.PGWIdentity) (MIP6AgentInfo, bool) {
	if !p.HasIdentity() {
		return MIP6AgentInfo{}, false
	}
	var info MIP6AgentInfo
	if p.MIPHomeAgentHost != nil {
		info.Host = strings.TrimSpace(*p.MIPHomeAgentHost)
	}
	if p.MIPHomeAgentRealm != nil {
		info.Realm = strings.TrimSpace(*p.MIPHomeAgentRealm)
	}
	if p.MIPHomeAgentIPv4 != nil {
		if ip := net.ParseIP(strings.TrimSpace(*p.MIPHomeAgentIPv4)); ip != nil {
			info.IPv4 = ip.To4()
		}
	}
	if p.MIPHomeAgentIPv6 != nil {
		if ip := net.ParseIP(strings.TrimSpace(*p.MIPHomeAgentIPv6)); ip != nil && ip.To4() == nil {
			info.IPv6 = ip
		}
	}
	return info, !info.Empty()
}

// NewMIP6AgentInfoAVP encodes info as MIP6-Agent-Info (RFC 5447 §4.2.1).
// These are IETF AVPs: vendor 0, M-bit set, V-bit clear (TS 29.272 Table
// 7.3.1/1, TS 29.273 §8.2.3). MIP-Home-Agent-Host needs both Destination-Realm
// and Destination-Host (RFC 4004 §7.11); when no realm is stored it is taken
// from the host FQDN minus its first label. The host part is omitted when no
// realm can be found, leaving the address(es); nil is returned when nothing
// encodable is left.
func NewMIP6AgentInfoAVP(info MIP6AgentInfo) *diam.AVP {
	var children []*diam.AVP
	if info.IPv4 != nil {
		children = append(children, diam.NewAVP(avpMIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(info.IPv4.To4())))
	}
	if info.IPv6 != nil {
		children = append(children, diam.NewAVP(avpMIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(info.IPv6)))
	}
	if info.Host != "" {
		realm := info.Realm
		if realm == "" {
			if i := strings.IndexByte(info.Host, '.'); i > 0 && i < len(info.Host)-1 {
				realm = info.Host[i+1:]
			}
		}
		if realm != "" {
			children = append(children, diam.NewAVP(avpMIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm)),
				diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(info.Host)),
			}}))
		}
	}
	if len(children) == 0 {
		return nil
	}
	return diam.NewAVP(avpMIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

// PDN-GW-Allocation-Type (TS 29.272 §7.3.44).
const (
	PDNGWAllocationStatic  = int32(0)
	PDNGWAllocationDynamic = int32(1)
)

const vendor3GPP = uint32(10415)

// APNPGWIdentity is the PGW part of an APN-Configuration (TS 29.272 §7.3.35),
// shared by S6a (ULA/IDR) and SWx (Non-3GPP-User-Data, TS 29.273 §8.2.3.1).
type APNPGWIdentity struct {
	MIP6AgentInfo            MIP6AgentInfo
	VisitedNetworkIdentifier string // optional, TS 29.272 §7.3.105
	AllocationType           int32  // PDN-GW-Allocation-Type
}

// PGWIdentitiesByAPN indexes stored PGW identities by their normalised APN
// (models.PGWIdentityAPNKey), skipping records with nothing encodable. All
// stored identities were learned at run time, so they are DYNAMIC.
func PGWIdentitiesByAPN(ids []models.PGWIdentity) map[string]*APNPGWIdentity {
	out := make(map[string]*APNPGWIdentity, len(ids))
	for i := range ids {
		info, ok := MIP6AgentInfoFromModel(&ids[i])
		if !ok {
			continue
		}
		p := &APNPGWIdentity{MIP6AgentInfo: info, AllocationType: PDNGWAllocationDynamic}
		if ids[i].VisitedNetworkID != nil {
			p.VisitedNetworkIdentifier = strings.TrimSpace(*ids[i].VisitedNetworkID)
		}
		out[models.PGWIdentityAPNKey(ids[i].APN)] = p
	}
	return out
}

// AppendPGWIdentityAVPs adds MIP6-Agent-Info, Visited-Network-Identifier and
// PDN-GW-Allocation-Type for p, in TS 29.272 §7.3.35 order (callers place them
// after EPS-Subscribed-QoS-Profile and before AMBR). Nothing is added when p
// is nil or names no encodable PGW, and PDN-GW-Allocation-Type is never sent
// without MIP6-Agent-Info, which it qualifies (TS 29.272 §7.3.44).
func AppendPGWIdentityAVPs(apnAVPs []*diam.AVP, p *APNPGWIdentity) []*diam.AVP {
	if p == nil {
		return apnAVPs
	}
	mip6 := NewMIP6AgentInfoAVP(p.MIP6AgentInfo)
	if mip6 == nil {
		return apnAVPs
	}
	apnAVPs = append(apnAVPs, mip6)
	if p.VisitedNetworkIdentifier != "" {
		apnAVPs = append(apnAVPs, diam.NewAVP(avp.VisitedNetworkIdentifier, avp.Mbit|avp.Vbit, vendor3GPP,
			datatype.OctetString(p.VisitedNetworkIdentifier)))
	}
	return append(apnAVPs, diam.NewAVP(avp.PDNGWAllocationType, avp.Mbit|avp.Vbit, vendor3GPP,
		datatype.Enumerated(p.AllocationType)))
}
