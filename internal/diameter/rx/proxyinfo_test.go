package rx

import (
	"bytes"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// writeConn records what is written to it.
type writeConn struct {
	diam.Conn
	buf bytes.Buffer
}

func (c *writeConn) Write(b []byte) (int, error) { return c.buf.Write(b) }

// The AAA, written by the handler itself, carries the AAR's Proxy-Info
// (RFC 6733 §6.2).
func TestAAACarriesProxyInfo(t *testing.T) {
	loadRxTestDict(t)
	req := diam.NewRequest(diam.AA, 16777236, dict.Default)
	req.NewAVP(avp.ProxyInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.ProxyHost, avp.Mbit, 0, datatype.DiameterIdentity("relay.test.net")),
		diam.NewAVP(avp.ProxyState, avp.Mbit, 0, datatype.OctetString("state")),
	}})
	conn := &writeConn{}
	if ans := aarHandlers(nil).answerThen(conn, req, req.Answer(diam.Success), func() {}); ans != nil {
		t.Fatal("answer returned instead of written")
	}
	ans, err := diam.ReadMessage(&conn.buf, dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	if pi, err := ans.FindAVP(avp.ProxyInfo, 0); err != nil || pi == nil {
		t.Fatal("AAA has no Proxy-Info")
	}
}
