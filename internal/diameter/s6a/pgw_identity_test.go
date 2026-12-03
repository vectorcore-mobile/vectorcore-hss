package s6a

import (
	"errors"
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// imsStore is twoAPNStore with "camera" replaced by "IMS" (upper case on
// purpose: APN matching is case-insensitive).
func imsStore(pgw ...models.PGWIdentity) *s6aTestStore {
	s := twoAPNStore(nil)
	s.apns[2].APN = "IMS"
	s.pgw = pgw
	return s
}

func imsPGW() models.PGWIdentity {
	return models.PGWIdentity{
		SubscriberID:      42,
		APN:               "ims",
		MIPHomeAgentHost:  strptr("topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org"),
		MIPHomeAgentRealm: strptr("epc.mnc435.mcc311.3gppnetwork.org"),
		MIPHomeAgentIPv4:  strptr("10.90.250.10"),
		Source:            models.PGWIdentitySourceSWxPGWUpdate,
	}
}

// apnConfigs returns each APN-Configuration's children keyed by
// Service-Selection (lower-cased as sent).
func apnConfigs(t *testing.T, ula *diam.Message) map[string][]*diam.AVP {
	t.Helper()
	subData, err := ula.FindAVP(avp.SubscriptionData, Vendor3GPP)
	if err != nil {
		t.Fatalf("missing Subscription-Data: %v", err)
	}
	out := map[string][]*diam.AVP{}
	for _, a := range subData.Data.(*diam.GroupedAVP).AVP {
		if a.Code != avp.APNConfigurationProfile {
			continue
		}
		for _, c := range a.Data.(*diam.GroupedAVP).AVP {
			if c.Code != avp.APNConfiguration {
				continue
			}
			children := c.Data.(*diam.GroupedAVP).AVP
			for _, cc := range children {
				if cc.Code == avp.ServiceSelection {
					out[string(cc.Data.Serialize())] = children
				}
			}
		}
	}
	return out
}

func childIndex(children []*diam.AVP, code, vendor uint32) int {
	for i, c := range children {
		if c.Code == code && c.VendorID == vendor {
			return i
		}
	}
	return -1
}

// pgwOf decodes MIP6-Agent-Info from an APN-Configuration's children.
func pgwOf(t *testing.T, children []*diam.AVP) (avputil.MIP6AgentInfo, bool) {
	t.Helper()
	i := childIndex(children, avp.MIP6AgentInfo, 0)
	if i < 0 {
		return avputil.MIP6AgentInfo{}, false
	}
	if children[i].Flags&avp.Vbit != 0 || children[i].Flags&avp.Mbit == 0 {
		t.Fatalf("MIP6-Agent-Info flags = %#x, want M set and V clear", children[i].Flags)
	}
	m := diam.NewMessage(0, 0, AppIDS6a, 0, 0, nil)
	m.AddAVP(children[i])
	return avputil.FindMIP6AgentInfo(m)
}

func TestULA_PGWIdentity_EmittedForStoredAPNOnly(t *testing.T) {
	ula := runULA(t, imsStore(imsPGW()))
	cfgs := apnConfigs(t, ula)

	ims := cfgs["IMS"]
	if ims == nil {
		t.Fatalf("no IMS APN-Configuration in %v", cfgs)
	}
	info, ok := pgwOf(t, ims)
	if !ok {
		t.Fatal("IMS APN-Configuration missing MIP6-Agent-Info")
	}
	if info.Host != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" ||
		info.Realm != "epc.mnc435.mcc311.3gppnetwork.org" || !info.IPv4.Equal(net.ParseIP("10.90.250.10")) {
		t.Fatalf("MIP6-Agent-Info = %+v", info)
	}
	i := childIndex(ims, avp.PDNGWAllocationType, Vendor3GPP)
	if i < 0 {
		t.Fatal("IMS APN-Configuration missing PDN-GW-Allocation-Type")
	}
	if v, ok := ims[i].Data.(datatype.Enumerated); !ok || int32(v) != PDNGWAllocationDynamic {
		t.Fatalf("PDN-GW-Allocation-Type = %v, want DYNAMIC(1)", ims[i].Data)
	}

	// TS 29.272 §7.3.35 order: QoS < MIP6-Agent-Info < PDN-GW-Allocation-Type < AMBR.
	qos := childIndex(ims, avp.EPSSubscribedQoSProfile, Vendor3GPP)
	mip := childIndex(ims, avp.MIP6AgentInfo, 0)
	ambr := childIndex(ims, avp.AMBR, Vendor3GPP)
	if !(qos < mip && mip < i && i < ambr) {
		t.Fatalf("AVP order qos=%d mip6=%d alloc=%d ambr=%d", qos, mip, i, ambr)
	}
	if childIndex(ims, avp.VisitedNetworkIdentifier, Vendor3GPP) >= 0 {
		t.Fatal("Visited-Network-Identifier sent without a stored value")
	}

	internet := cfgs["internet"]
	if _, ok := pgwOf(t, internet); ok || childIndex(internet, avp.PDNGWAllocationType, Vendor3GPP) >= 0 {
		t.Fatal("internet APN-Configuration must not carry a PGW identity")
	}
}

func TestULA_PGWIdentity_AbsentWithoutStoredIdentity(t *testing.T) {
	other := imsPGW()
	other.APN = "not-subscribed"
	for name, store := range map[string]*s6aTestStore{
		"none":           imsStore(),
		"other APN only": imsStore(other),
		"lookup error":   func() *s6aTestStore { s := imsStore(imsPGW()); s.pgwErr = errors.New("db down"); return s }(),
	} {
		t.Run(name, func(t *testing.T) {
			for apn, children := range apnConfigs(t, runULA(t, store)) {
				if childIndex(children, avp.MIP6AgentInfo, 0) >= 0 ||
					childIndex(children, avp.PDNGWAllocationType, Vendor3GPP) >= 0 {
					t.Fatalf("APN %q carries a PGW identity", apn)
				}
			}
		})
	}
}

func TestULA_PGWIdentity_VisitedNetworkAndDerivedRealm(t *testing.T) {
	p := imsPGW()
	p.MIPHomeAgentRealm = nil
	p.MIPHomeAgentIPv4 = nil
	p.VisitedNetworkID = strptr("mnc001.mcc001.3gppnetwork.org")
	ims := apnConfigs(t, runULA(t, imsStore(p)))["IMS"]

	info, ok := pgwOf(t, ims)
	if !ok || info.Realm != "s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" || info.IPv4 != nil {
		t.Fatalf("MIP6-Agent-Info = %+v ok=%v", info, ok)
	}
	i := childIndex(ims, avp.VisitedNetworkIdentifier, Vendor3GPP)
	if i < 0 || string(ims[i].Data.Serialize()) != "mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("Visited-Network-Identifier missing or wrong (index %d)", i)
	}
	if childIndex(ims, avp.MIP6AgentInfo, 0) > i || i > childIndex(ims, avp.PDNGWAllocationType, Vendor3GPP) {
		t.Fatal("Visited-Network-Identifier out of TS 29.272 §7.3.35 order")
	}
}

// A stored host with no realm and no dot, and no address, cannot be encoded:
// nothing is sent rather than an empty MIP6-Agent-Info.
func TestULA_PGWIdentity_UnencodableIsOmitted(t *testing.T) {
	p := imsPGW()
	p.MIPHomeAgentHost = strptr("pgw1")
	p.MIPHomeAgentRealm = nil
	p.MIPHomeAgentIPv4 = nil
	ims := apnConfigs(t, runULA(t, imsStore(p)))["IMS"]
	if childIndex(ims, avp.MIP6AgentInfo, 0) >= 0 || childIndex(ims, avp.PDNGWAllocationType, Vendor3GPP) >= 0 {
		t.Fatal("unencodable PGW identity was sent")
	}
}
