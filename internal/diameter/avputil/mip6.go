package avputil

import (
	"net"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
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
