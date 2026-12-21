package diameter

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
)

// dialRawPeer completes CER/CEA as a relay and delivers every later message
// from the server to the returned channel.
func dialRawPeer(t *testing.T, addr string) (diam.Conn, <-chan *diam.Message) {
	t.Helper()
	msgs := make(chan *diam.Message, 4)
	conn, err := diam.Dial(addr, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { msgs <- m }), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Close)
	cer := diam.NewRequest(diam.CapabilitiesExchange, 0, dict.Default)
	cer.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("dra.test.net"))
	cer.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	cer.NewAVP(avp.HostIPAddress, avp.Mbit, 0, datatype.Address(net.ParseIP("127.0.0.1")))
	cer.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(0))
	cer.NewAVP(avp.ProductName, 0, 0, datatype.UTF8String("panic-test"))
	cer.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(appIDRelay))
	if _, err := cer.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	if cea := receive(t, msgs); cea.Header.CommandCode != diam.CapabilitiesExchange {
		t.Fatalf("got %v, want a CEA", cea)
	}
	return conn, msgs
}

func receive(t *testing.T, msgs <-chan *diam.Message) *diam.Message {
	t.Helper()
	select {
	case m := <-msgs:
		return m
	case <-time.After(5 * time.Second):
		t.Fatal("no message from the server: connection closed?")
		return nil
	}
}

func testAIR(sessionID string) *diam.Message {
	req := diam.NewRequest(diam.AuthenticationInformation, appIDS6a, dict.Default)
	req.Header.CommandFlags |= diam.ProxiableFlag
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("mme.test.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("001010000000001"))
	req.NewAVP(avp.VisitedPLMNID, avp.Mbit|avp.Vbit, avputil.Vendor3GPP, datatype.OctetString("\x00\xf1\x10"))
	for _, host := range []string{"relay1.test.net", "relay2.test.net"} {
		req.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity(host)),
			diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString("state")),
		}})
	}
	return req
}

func checkUnableToComply(t *testing.T, req, ans *diam.Message) {
	t.Helper()
	if ans.Header.CommandFlags&diam.RequestFlag != 0 || ans.Header.HopByHopID != req.Header.HopByHopID ||
		ans.Header.EndToEndID != req.Header.EndToEndID {
		t.Errorf("header %v does not answer %v", ans.Header, req.Header)
	}
	if ans.Header.CommandFlags&diam.ProxiableFlag == 0 {
		t.Error("P bit not copied from the request (RFC 6733 §6.2)")
	}
	rc, err := ans.FindAVP(avp.ResultCode, 0)
	if err != nil || rc.Data != datatype.Unsigned32(diam.UnableToComply) {
		t.Errorf("Result-Code = %v, %v, want 5012", rc, err)
	}
	want, _ := req.FindAVP(avp.SessionID, 0)
	if got, err := ans.FindAVP(avp.SessionID, 0); err != nil || got.Data != want.Data {
		t.Errorf("Session-Id = %v, %v, want %v", got, err, want.Data)
	}
	var hosts []datatype.Type
	for _, a := range ans.AVP {
		if a.Code == avp.ProxyInfo {
			hosts = append(hosts, a.Data.(*diam.GroupedAVP).AVP[0].Data)
		}
	}
	if len(hosts) != 2 || hosts[0] != datatype.DiameterIdentity("relay1.test.net") || hosts[1] != datatype.DiameterIdentity("relay2.test.net") {
		t.Errorf("Proxy-Info hosts = %v, want relay1, relay2 in order", hosts)
	}
}

// The test server has no store, so the real AIR handler panics. Each AIR is
// answered, on the same connection.
func TestHandlerPanicIsAnsweredAndConnectionKept(t *testing.T) {
	_, addr := startTestServer(t) // S6a admission limit 1: a leaked slot would answer 3004
	conn, msgs := dialRawPeer(t, addr)
	for _, sid := range []string{"mme.test.net;1;1", "mme.test.net;1;2"} {
		req := testAIR(sid)
		if _, err := req.WriteTo(conn); err != nil {
			t.Fatal(err)
		}
		ans := receive(t, msgs)
		checkUnableToComply(t, req, ans)
		if !avputil.HasSupportedFeatures(ans) {
			t.Error("no Supported-Features in the answer (TS 29.229 §7.2)")
		}
	}
}

func TestAnswerHandlerPanicKeepsConnection(t *testing.T) {
	s, addr := startTestServer(t)
	called := make(chan struct{}, 1)
	s.sm.HandleFunc("CLA", func(diam.Conn, *diam.Message) {
		called <- struct{}{}
		panic("test")
	})
	conn, msgs := dialRawPeer(t, addr)
	cla := testAIR("mme.test.net;1;1").Answer(diam.Success)
	cla.Header.CommandCode = diam.CancelLocation
	if _, err := cla.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("CLA handler not called")
	}
	req := testAIR("mme.test.net;1;2")
	if _, err := req.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	checkUnableToComply(t, req, receive(t, msgs))
}

func TestWriteAnswerReturnsEncodingPanic(t *testing.T) {
	ans := testAIR("mme.test.net;1;1").Answer(diam.Success)
	ans.AVP = append(ans.AVP, &diam.AVP{Code: avp.UserName}) // no Data: encoding panics
	err := writeAnswer(newFakeConn("peer"), ans)
	var pe *avputil.PanicError
	if !errors.As(err, &pe) {
		t.Fatalf("writeAnswer() = %v, want a *PanicError", err)
	}
}

// RFC 6733 §6.2 on the normal answer path: an SWx RTR (answered
// DIAMETER_COMMAND_UNSUPPORTED) gets the request's Proxy-Info back.
func TestAnswerCarriesProxyInfo(t *testing.T) {
	_, addr := startTestServer(t)
	conn, msgs := dialRawPeer(t, addr)
	air := testAIR("aaa.test.net;1;1")
	req := diam.NewRequest(304, 16777265, dict.Default)
	req.Header.CommandFlags |= diam.ProxiableFlag
	for _, a := range air.AVP {
		if a.Code == avp.SessionID || a.Code == avp.OriginHost || a.Code == avp.OriginRealm || a.Code == avp.ProxyInfo {
			req.AddAVP(a)
		}
	}
	if _, err := req.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	ans := receive(t, msgs)
	var hosts []datatype.Type
	for _, a := range ans.AVP {
		if a.Code == avp.ProxyInfo {
			hosts = append(hosts, a.Data.(*diam.GroupedAVP).AVP[0].Data)
		}
	}
	if len(hosts) != 2 || hosts[0] != datatype.DiameterIdentity("relay1.test.net") || hosts[1] != datatype.DiameterIdentity("relay2.test.net") {
		t.Errorf("Proxy-Info hosts = %v, want relay1, relay2 in order", hosts)
	}
}
