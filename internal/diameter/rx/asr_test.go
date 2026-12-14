package rx

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"
)

const (
	afHost  = "pcscf.ims.mnc099.mcc246.3gppnetwork.org"
	afRealm = "ims.mnc099.mcc246.3gppnetwork.org"
	imsGx   = "smf;1790704676;51;app_gx"
)

// afConn records the ASRs written to the AF and answers them with asa.
type afConn struct {
	diam.Conn
	mu   sync.Mutex
	sent []*diam.Message
	asa  uint32 // Result-Code of the ASA; 0: never answer
	h    *Handlers
}

func (c *afConn) Write(b []byte) (int, error) {
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent = append(c.sent, m)
	c.mu.Unlock()
	if c.asa != 0 {
		ans := diam.NewMessage(m.Header.CommandCode, m.Header.CommandFlags&^diam.RequestFlag, AppIDRx,
			m.Header.HopByHopID, m.Header.EndToEndID, dict.Default)
		sid, _ := m.FindAVP(avp.SessionID, 0)
		ans.AddAVP(sid)
		ans.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(c.asa))
		go c.h.HandleAnswer(nil, ans)
	}
	return len(b), nil
}

// asrPeers resolves the AF; every other lookup (a PGW for a Gx RAR) is
// counted and fails.
type asrPeers struct {
	af        *afConn
	pgwLookup int
}

func (p *asrPeers) GetConn(host string) (diam.Conn, bool) {
	if host == afHost && p.af != nil {
		return p.af, true
	}
	p.pgwLookup++
	return nil, false
}

type asrTest struct {
	h       *Handlers
	af      *afConn
	peers   *asrPeers
	expires []func()
}

func newASRTest(t *testing.T, asa uint32) *asrTest {
	t.Helper()
	buildAAR(t, "dict-load") // loads the dictionaries
	at := &asrTest{}
	at.af = &afConn{asa: asa}
	at.peers = &asrPeers{af: at.af}
	at.h = &Handlers{
		store: aarStore{b: newCaptureBindingStore()}, log: zap.NewNop(), peers: at.peers,
		originHost: "pcrf.epc.mnc099.mcc246.3gppnetwork.org", originRealm: "epc.mnc099.mcc246.3gppnetwork.org",
		sessions: map[string]*rxSession{}, pending: map[txKey]chan *diam.Message{},
		async:      func(f func()) { f() },
		afterFunc:  func(_ time.Duration, f func()) { at.expires = append(at.expires, f) },
		asaTimeout: 50 * time.Millisecond, abortGrace: time.Minute,
	}
	at.af.h = at.h
	return at
}

func (at *asrTest) aar(t *testing.T, sid string, components ...*diam.AVP) {
	t.Helper()
	ans, err := at.h.AAR(nil, buildAAR(t, sid, components...))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	if rc, _ := answerCodes(t, ans); rc != diam.Success {
		t.Fatalf("AAR Result-Code %d", rc)
	}
}

func (at *asrTest) str(t *testing.T, sid string) uint32 {
	t.Helper()
	rc, _ := at.strCodes(t, sid)
	return rc
}

func (at *asrTest) strCodes(t *testing.T, sid string) (uint32, uint32) {
	t.Helper()
	return answerCodes(t, at.strMessage(t, sid))
}

func (at *asrTest) strMessage(t *testing.T, sid string) *diam.Message {
	t.Helper()
	m := diam.NewRequest(diam.SessionTermination, AppIDRx, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(afHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(afRealm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDRx))
	m.NewAVP(avp.TerminationCause, avp.Mbit, 0, datatype.Enumerated(1))
	ans, err := at.h.STR(nil, m)
	if err != nil {
		t.Fatalf("STR: %v", err)
	}
	return ans
}

func (at *asrTest) has(sid string) bool {
	at.h.mu.Lock()
	defer at.h.mu.Unlock()
	_, ok := at.h.sessions[sid]
	return ok
}

// TS 29.214 §4.4.6.1: an ASR on each Rx session bound to the ended IP-CAN
// session, the AF signalling session included (§5.6.7 format, Abort-Cause
// BEARER_RELEASED, §5.3.1); other sessions are untouched.
func TestGxTerminationSendsASROnEveryBoundRxSession(t *testing.T) {
	at := newASRTest(t, diam.Success)
	at.aar(t, "pcscf;1;signalling", mediaComponent(0, nil, mediaSub{flowUsage: uptr(FlowUsageAFSignalling), fds: sipFlows}))
	at.aar(t, "pcscf;1;call", mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows}))
	at.h.sessions["pcscf;1;other"] = &rxSession{gxSessionID: "smf;1790704676;50;app_gx", afHost: afHost, afRealm: afRealm}

	at.h.GxSessionTerminated(imsGx)

	if len(at.af.sent) != 2 {
		t.Fatalf("%d ASRs, want 2", len(at.af.sent))
	}
	got := map[string]bool{}
	for _, m := range at.af.sent {
		if m.Header.CommandCode != cmdASR || m.Header.CommandFlags&diam.ProxiableFlag == 0 || m.Header.ApplicationID != AppIDRx {
			t.Fatalf("not an Rx ASR with 'P': %v", m.Header)
		}
		sid, _ := m.FindAVP(avp.SessionID, 0)
		got[string(sid.Data.(datatype.UTF8String))] = true
		for code, want := range map[uint32]string{avp.DestinationHost: afHost, avp.DestinationRealm: afRealm} {
			a, err := m.FindAVP(code, 0)
			if err != nil || string(a.Data.(datatype.DiameterIdentity)) != want {
				t.Fatalf("AVP %d = %v, want %q", code, a, want)
			}
		}
		if a, err := m.FindAVP(avp.AuthApplicationID, 0); err != nil || uint32(a.Data.(datatype.Unsigned32)) != AppIDRx {
			t.Fatal("Auth-Application-Id missing or wrong")
		}
		if a, err := m.FindAVP(avpAbortCause, Vendor3GPP); err != nil || int(a.Data.(datatype.Enumerated)) != AbortCauseBearerReleased {
			t.Fatalf("Abort-Cause = %v, want BEARER_RELEASED", a)
		}
	}
	if !got["pcscf;1;signalling"] || !got["pcscf;1;call"] {
		t.Fatalf("ASR sessions %v", got)
	}
	if at.h.sessions["pcscf;1;other"].aborted {
		t.Fatal("Rx session of another Gx session aborted")
	}

	// A second CCR-T for the same session sends nothing new.
	at.h.GxSessionTerminated(imsGx)
	if len(at.af.sent) != 2 {
		t.Fatal("aborted sessions got a second ASR")
	}
}

// TS 29.213 IP-CAN session termination steps 11-12: the STR after the ASR is
// answered with DIAMETER_SUCCESS and removes no rules (the Gx session is gone).
func TestSTRAfterASRSendsNoGxRAR(t *testing.T) {
	at := newASRTest(t, diam.Success)
	at.aar(t, "pcscf;1;call", mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows}))
	at.h.sessions["pcscf;1;call"].ruleNames = []string{"rx-1"} // as if the RAR had worked
	at.h.GxSessionTerminated(imsGx)
	before := at.peers.pgwLookup
	if rc := at.str(t, "pcscf;1;call"); rc != diam.Success {
		t.Fatalf("STA Result-Code %d", rc)
	}
	if at.peers.pgwLookup != before {
		t.Fatal("Gx RAR attempted for a terminated Gx session")
	}
	if at.has("pcscf;1;call") {
		t.Fatal("Rx session kept after the STR")
	}
	// The grace timer finds nothing left to drop.
	for _, f := range at.expires {
		f()
	}
}

// No ASA, an error ASA, or an ASA with no STR: the session is dropped after
// the grace period, not kept forever.
func TestAbortedRxSessionDroppedWithoutSTR(t *testing.T) {
	for name, asa := range map[string]uint32{"no ASA": 0, "error ASA": diam.UnknownSessionID, "ASA, no STR": diam.Success} {
		t.Run(name, func(t *testing.T) {
			at := newASRTest(t, asa)
			at.aar(t, "pcscf;1;call", mediaComponent(1, uptr(MediaTypeAudio), mediaSub{fds: sipFlows}))
			at.h.GxSessionTerminated(imsGx)
			if len(at.af.sent) != 1 {
				t.Fatal("no ASR")
			}
			if !at.has("pcscf;1;call") {
				t.Fatal("dropped before the grace period")
			}
			if len(at.expires) != 1 {
				t.Fatalf("%d grace timers, want 1", len(at.expires))
			}
			at.expires[0]()
			if at.has("pcscf;1;call") {
				t.Fatal("aborted session kept after the grace period")
			}
			if n := len(at.h.pending); n != 0 {
				t.Fatalf("%d pending ASRs left", n)
			}
		})
	}
}

// A grace timer does not drop a session re-established by a new AAR.
func TestGraceTimerKeepsReestablishedSession(t *testing.T) {
	at := newASRTest(t, diam.Success)
	at.aar(t, "pcscf;1;call")
	at.h.GxSessionTerminated(imsGx)
	at.aar(t, "pcscf;1;call") // bound again (the test store still has the Gx session)
	at.expires[0]()
	if !at.has("pcscf;1;call") {
		t.Fatal("re-established Rx session dropped by the old grace timer")
	}
}

// PCRF-6: an STR for an Rx session the PCRF does not hold is answered with
// DIAMETER_UNKNOWN_SESSION_ID (5002) in Result-Code (RFC 6733 §7.1.5, §8.4.2).
func TestSTRForUnknownRxSessionAnswered(t *testing.T) {
	at := newASRTest(t, diam.Success)
	rc, er := at.strCodes(t, "pcscf;1;gone")
	if rc != diam.UnknownSessionID || er != 0 {
		t.Fatalf("STA Result-Code %d, Experimental-Result-Code %d; want Result-Code %d", rc, er, diam.UnknownSessionID)
	}
}

// An STR for a held Rx session still succeeds and drops the session.
func TestSTRForKnownRxSession(t *testing.T) {
	at := newASRTest(t, diam.Success)
	at.aar(t, "pcscf;1;call")
	if rc := at.str(t, "pcscf;1;call"); rc != diam.Success {
		t.Fatalf("STA Result-Code %d", rc)
	}
	if at.has("pcscf;1;call") {
		t.Fatal("session kept after STR")
	}
	if rc := at.str(t, "pcscf;1;call"); rc != diam.UnknownSessionID {
		t.Fatalf("second STA Result-Code %d, want %d", rc, diam.UnknownSessionID)
	}
}
