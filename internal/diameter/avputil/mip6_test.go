package avputil

import (
	"net"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

func mip6Children() []*diam.AVP {
	return []*diam.AVP{
		diam.NewAVP(avpMIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(net.ParseIP("10.0.0.1"))),
		diam.NewAVP(avpMIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(net.ParseIP("2001:db8::1"))),
		diam.NewAVP(avpMIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc.example.org")),
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("pgw1.epc.example.org")),
		}}),
	}
}

func checkInfo(t *testing.T, info MIP6AgentInfo, ok bool) {
	t.Helper()
	if !ok || info.Host != "pgw1.epc.example.org" || info.Realm != "epc.example.org" ||
		!info.IPv4.Equal(net.ParseIP("10.0.0.1")) || !info.IPv6.Equal(net.ParseIP("2001:db8::1")) {
		t.Fatalf("info = %+v ok=%v", info, ok)
	}
}

func TestFindMIP6AgentInfoGrouped(t *testing.T) {
	msg := diam.NewRequest(301, 16777265, dict.Default)
	msg.NewAVP(avpMIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: mip6Children()})
	info, ok := FindMIP6AgentInfo(msg)
	checkInfo(t, info, ok)
}

// A dictionary that does not know MIP6-Agent-Info leaves it as raw bytes.
func TestFindMIP6AgentInfoUndecoded(t *testing.T) {
	var raw []byte
	for _, c := range mip6Children() {
		b, err := c.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, b...)
	}
	msg := diam.NewRequest(301, 16777265, dict.Default)
	msg.NewAVP(avpMIP6AgentInfo, avp.Mbit, 0, datatype.Unknown(raw))
	info, ok := FindMIP6AgentInfo(msg)
	checkInfo(t, info, ok)
}

func TestFindMIP6AgentInfoAbsentOrEmpty(t *testing.T) {
	msg := diam.NewRequest(301, 16777265, dict.Default)
	if _, ok := FindMIP6AgentInfo(msg); ok {
		t.Fatal("ok for absent AVP")
	}
	msg.NewAVP(avpMIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{})
	if _, ok := FindMIP6AgentInfo(msg); ok {
		t.Fatal("ok for empty AVP")
	}
}

func TestRawAddress(t *testing.T) {
	if ip := rawAddress([]byte{0, 1, 10, 0, 0, 1}); !ip.Equal(net.ParseIP("10.0.0.1")) {
		t.Fatalf("v4 = %v", ip)
	}
	if ip := rawAddress([]byte{0, 1, 10}); ip != nil {
		t.Fatalf("short = %v", ip)
	}
}

func TestNewMIP6AgentInfoAVPRoundTrip(t *testing.T) {
	s := func(v string) *string { return &v }
	info, ok := MIP6AgentInfoFromModel(&models.PGWIdentity{
		MIPHomeAgentHost:  s("pgw1.epc.example.org"),
		MIPHomeAgentRealm: s("epc.example.org"),
		MIPHomeAgentIPv4:  s("10.0.0.1"),
		MIPHomeAgentIPv6:  s("2001:db8::1"),
	})
	if !ok {
		t.Fatal("FromModel not ok")
	}
	a := NewMIP6AgentInfoAVP(info)
	if a.VendorID != 0 || a.Flags != avp.Mbit {
		t.Fatalf("vendor/flags = %d/%#x, want 0/M", a.VendorID, a.Flags)
	}
	msg := diam.NewRequest(316, 16777251, dict.Default)
	msg.AddAVP(a)
	got, ok := FindMIP6AgentInfo(msg)
	checkInfo(t, got, ok)
}

func TestMIP6AgentInfoFromModelRejectsEmptyOrBad(t *testing.T) {
	s := func(v string) *string { return &v }
	for _, p := range []*models.PGWIdentity{nil, {}, {MIPHomeAgentRealm: s("r")}, {MIPHomeAgentIPv4: s("not-an-ip")}} {
		if _, ok := MIP6AgentInfoFromModel(p); ok {
			t.Fatalf("ok for %+v", p)
		}
	}
	if NewMIP6AgentInfoAVP(MIP6AgentInfo{Host: "nodots"}) != nil {
		t.Fatal("encoded host without realm")
	}
}
