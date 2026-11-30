package swx

import (
	"errors"
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func strPtr(s string) *string { return &s }

// imsInternetStore: default APN "internet", second APN "IMS" (upper case on
// purpose: APN matching is case-insensitive).
func imsInternetStore(pgw ...models.PGWIdentity) *pgwStore {
	s := newPGWStore()
	s.sub.APNList = "1,2"
	s.apns[1] = &models.APN{APNID: 1, APN: "internet", APNAMBRDown: 1000, APNAMBRUp: 1000, QCI: 9, ARPPriority: 8}
	s.apns[2] = &models.APN{APNID: 2, APN: "IMS", APNAMBRDown: 1000, APNAMBRUp: 1000, QCI: 5, ARPPriority: 1}
	s.pgw = pgw
	return s
}

func lteIMSPGW() models.PGWIdentity {
	return models.PGWIdentity{
		SubscriberID:      42,
		APN:               "ims",
		MIPHomeAgentHost:  strPtr("topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org"),
		MIPHomeAgentRealm: strPtr("epc.mnc435.mcc311.3gppnetwork.org"),
		MIPHomeAgentIPv4:  strPtr("10.90.250.10"),
		Source:            models.PGWIdentitySourceS6aNOR,
	}
}

// saaAPNConfigs runs SAR REGISTRATION, decodes the SAA from its wire bytes
// and returns each APN-Configuration's children keyed by Service-Selection.
func saaAPNConfigs(t *testing.T, store *pgwStore) map[string][]*diam.AVP {
	t.Helper()
	ans, err := newPGWTestHandlers(store).SAR(nil, sarWithType(pgwTestIMSI, sarRegistration))
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	ans = overTheWire(t, ans)
	ud := findAVPDirect(ans, avpNon3GPPUserData, Vendor3GPP)
	if ud == nil {
		t.Fatal("missing Non-3GPP-User-Data")
	}
	out := map[string][]*diam.AVP{}
	for _, a := range ud.Data.(*diam.GroupedAVP).AVP {
		if a.Code != avp.APNConfiguration {
			continue
		}
		children := groupChildren(t, a)
		for _, c := range children {
			if c.Code == avp.ServiceSelection {
				out[string(c.Data.Serialize())] = children
			}
		}
	}
	return out
}

// groupChildren returns a grouped AVP's children. The HSS's SWx dictionary
// does not define APN-Configuration (the HSS only sends it), so after a wire
// round-trip it arrives undecoded and is decoded here with the S6a
// definition (TS 29.273 §8.2.3.1 reuses TS 29.272 §7.3.35).
func groupChildren(t *testing.T, a *diam.AVP) []*diam.AVP {
	t.Helper()
	switch d := a.Data.(type) {
	case *diam.GroupedAVP:
		return d.AVP
	case datatype.Unknown:
		g, err := diam.DecodeGrouped(datatype.Grouped(d), 16777251, dict.Default)
		if err != nil {
			t.Fatalf("decode APN-Configuration: %v", err)
		}
		return g.AVP
	}
	t.Fatalf("APN-Configuration data type %T", a.Data)
	return nil
}

func childIdx(children []*diam.AVP, code, vendor uint32) int {
	for i, c := range children {
		if c.Code == code && c.VendorID == vendor {
			return i
		}
	}
	return -1
}

func agentInfo(children []*diam.AVP) (avputil.MIP6AgentInfo, bool) {
	i := childIdx(children, avp.MIP6AgentInfo, 0)
	if i < 0 {
		return avputil.MIP6AgentInfo{}, false
	}
	m := diam.NewMessage(0, 0, AppIDSWx, 0, 0, nil)
	m.AddAVP(children[i])
	return avputil.FindMIP6AgentInfo(m)
}

func TestSAANon3GPPUserDataCarriesPGWIdentity(t *testing.T) {
	loadTestDict(t)
	cfgs := saaAPNConfigs(t, imsInternetStore(lteIMSPGW()))

	ims := cfgs["IMS"]
	info, ok := agentInfo(ims)
	if !ok || info.Host != "topon.s5.pgw1.epc.mnc435.mcc311.3gppnetwork.org" ||
		info.Realm != "epc.mnc435.mcc311.3gppnetwork.org" || !info.IPv4.Equal(net.ParseIP("10.90.250.10")) {
		t.Fatalf("IMS MIP6-Agent-Info = %+v ok=%v", info, ok)
	}
	alloc := childIdx(ims, avp.PDNGWAllocationType, Vendor3GPP)
	if alloc < 0 {
		t.Fatal("IMS APN-Configuration missing PDN-GW-Allocation-Type")
	}
	if v, ok := ims[alloc].Data.(datatype.Enumerated); !ok || int32(v) != avputil.PDNGWAllocationDynamic {
		t.Fatalf("PDN-GW-Allocation-Type = %v", ims[alloc].Data)
	}
	qos := childIdx(ims, avp.EPSSubscribedQoSProfile, Vendor3GPP)
	mip := childIdx(ims, avp.MIP6AgentInfo, 0)
	ambr := childIdx(ims, avp.AMBR, Vendor3GPP)
	if !(qos < mip && mip < alloc && alloc < ambr) {
		t.Fatalf("AVP order qos=%d mip6=%d alloc=%d ambr=%d", qos, mip, alloc, ambr)
	}

	if _, ok := agentInfo(cfgs["internet"]); ok || childIdx(cfgs["internet"], avp.PDNGWAllocationType, Vendor3GPP) >= 0 {
		t.Fatal("internet APN-Configuration must not carry a PGW identity")
	}
}

func TestSAANon3GPPUserDataWithoutPGWIdentity(t *testing.T) {
	loadTestDict(t)
	errStore := imsInternetStore(lteIMSPGW())
	errStore.pgwErr = errors.New("db down")
	for name, store := range map[string]*pgwStore{
		"none":         imsInternetStore(),
		"lookup error": errStore,
	} {
		t.Run(name, func(t *testing.T) {
			cfgs := saaAPNConfigs(t, store)
			if len(cfgs) != 2 {
				t.Fatalf("APN-Configurations = %d, want 2", len(cfgs))
			}
			for apn, children := range cfgs {
				if childIdx(children, avp.MIP6AgentInfo, 0) >= 0 || childIdx(children, avp.PDNGWAllocationType, Vendor3GPP) >= 0 {
					t.Fatalf("APN %q carries a PGW identity", apn)
				}
			}
		})
	}
}
