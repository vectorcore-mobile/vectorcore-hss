package s6a

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

const idrTestMME = "mme01.epc.mnc435.mcc311.3gppnetwork.org"

type idrCaptureConn struct{ bytes.Buffer }

func (c *idrCaptureConn) WriteStream(b []byte, _ uint) (int, error) { return c.Write(b) }
func (c *idrCaptureConn) Close()                                    {}
func (c *idrCaptureConn) LocalAddr() net.Addr                       { return &net.TCPAddr{} }
func (c *idrCaptureConn) RemoteAddr() net.Addr                      { return &net.TCPAddr{} }
func (c *idrCaptureConn) TLS() *tls.ConnectionState                 { return nil }
func (c *idrCaptureConn) Dictionary() *dict.Parser                  { return dict.Default }
func (c *idrCaptureConn) Context() context.Context                  { return context.Background() }
func (c *idrCaptureConn) SetContext(context.Context)                {}
func (c *idrCaptureConn) Connection() net.Conn                      { return nil }

type idrPeers struct{ conn *idrCaptureConn }

func (p *idrPeers) GetConn(host string) (diam.Conn, bool) {
	if host != idrTestMME {
		return nil, false
	}
	return p.conn, true
}

// The HSS only sends IDR, so its dictionary has no Insert-Subscriber-Data
// command; the test adds a minimal one to decode what was sent. Handlers
// built by newS6aTestHandlers replace dict.Default (basedict.Load), so the
// command is added again whenever the current dictionary lacks it.
func loadIDRDict(t *testing.T) {
	t.Helper()
	if _, err := dict.Default.FindCommand(AppIDS6a, cmdIDR); err == nil {
		return
	}
	const x = `<?xml version="1.0" encoding="UTF-8"?>
<diameter><application id="16777251" type="auth" name="S6a IDR test">
  <command code="319" short="ID" name="Insert-Subscriber-Data">
    <request><rule avp="Session-Id" required="true" max="1"/></request>
    <answer><rule avp="Session-Id" required="true" max="1"/></answer>
  </command>
</application></diameter>`
	if err := dict.Default.Load(strings.NewReader(x)); err != nil {
		t.Fatalf("load IDR test dict: %v", err)
	}
}

// sendIDR runs SendIDR against store and returns the decoded IDR, or nil
// when nothing was sent.
func sendIDR(t *testing.T, store *s6aTestStore, imsi string) *diam.Message {
	t.Helper()
	conn := &idrCaptureConn{}
	h := newS6aTestHandlers(store)
	h.peers = &idrPeers{conn: conn}
	h.SendIDR(imsi)
	if conn.Len() == 0 {
		return nil
	}
	loadIDRDict(t)
	m, err := diam.ReadMessage(bytes.NewReader(conn.Bytes()), dict.Default)
	if err != nil {
		t.Fatalf("decode IDR: %v", err)
	}
	return m
}

func TestIDR_CarriesStoredPGWIdentity(t *testing.T) {
	store := imsStore(imsPGW())
	mme := idrTestMME
	store.sub.ServingMME = &mme

	idr := sendIDR(t, store, store.sub.IMSI)
	if idr == nil {
		t.Fatal("no IDR sent to the serving MME")
	}
	if idr.Header.CommandCode != cmdIDR {
		t.Fatalf("command = %d, want IDR", idr.Header.CommandCode)
	}
	cfgs := apnConfigs(t, idr)
	if _, ok := pgwOf(t, cfgs["IMS"]); !ok {
		t.Fatal("IDR IMS APN-Configuration missing MIP6-Agent-Info")
	}
	if _, ok := pgwOf(t, cfgs["internet"]); ok {
		t.Fatal("IDR internet APN-Configuration carries a PGW identity")
	}
}

func TestIDR_SkippedWithoutServingMME(t *testing.T) {
	if idr := sendIDR(t, imsStore(imsPGW()), "204950000000755"); idr != nil {
		t.Fatal("IDR sent with no serving MME")
	}
}

// A subscriber lookup error used to dereference a nil subscriber and panic;
// with IDR now sent automatically after SWx PGW_UPDATE that would crash the
// process.
func TestIDR_LookupErrorDoesNotPanic(t *testing.T) {
	store := imsStore()
	store.subErr = errors.New("db down")
	if idr := sendIDR(t, store, "204950000000755"); idr != nil {
		t.Fatal("IDR sent after lookup error")
	}
}
