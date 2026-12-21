package avputil

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

func proxyInfo(host string) *diam.AVP {
	return diam.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity(host)),
		diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString("state")),
	}})
}

func proxyHosts(m *diam.Message) []string {
	var hosts []string
	for _, a := range m.AVP {
		if a.Code == avp.ProxyInfo {
			hosts = append(hosts, string(a.Data.(*diam.GroupedAVP).AVP[0].Data.(datatype.DiameterIdentity)))
		}
	}
	return hosts
}

// RFC 6733 §6.2: the request's Proxy-Info AVPs, in the same order, once.
func TestAddProxyInfo(t *testing.T) {
	req := diam.NewRequest(diam.AuthenticationInformation, 16777251, dict.Default)
	req.AddAVP(proxyInfo("relay1.test.net"))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.test.net"))
	req.AddAVP(proxyInfo("relay2.test.net"))

	ans := req.Answer(diam.Success)
	AddProxyInfo(req, ans)
	AddProxyInfo(req, ans)
	if got := proxyHosts(ans); len(got) != 2 || got[0] != "relay1.test.net" || got[1] != "relay2.test.net" {
		t.Fatalf("Proxy-Info hosts = %v, want [relay1.test.net relay2.test.net]", got)
	}

	plain := diam.NewRequest(diam.AuthenticationInformation, 16777251, dict.Default)
	ans = plain.Answer(diam.Success)
	n := len(ans.AVP)
	AddProxyInfo(plain, ans)
	if len(ans.AVP) != n {
		t.Fatal("AVPs added for a request without Proxy-Info")
	}
}
