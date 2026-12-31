//go:build linux

package diameter

import (
	"encoding/binary"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/ishidawataru/sctp"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// atDepth runs f below n extra stack frames of at least 64 bytes each.
//
//go:noinline
func atDepth(n int, f func()) byte {
	var pad [64]byte
	pad[n%64] = byte(n)
	if n == 0 {
		f()
		return pad[0]
	}
	return atDepth(n-1, f) + pad[(n+1)%64]
}

// sweepDepths runs f on a fresh goroutine at each of many stack depths, so
// that some of them leave the stack about to grow inside f.
func sweepDepths(f func()) {
	for n := 0; n < 200; n++ {
		done := make(chan struct{})
		go func() {
			defer close(done)
			atDepth(n, f)
		}()
		<-done
	}
}

// listenSCTPTest leaves closing the listener to the caller, who must do it only
// once: SCTPListener.Close closes the same fd number again on a second call, and
// by then that can be a socket of another test. diam.Server.Serve closes its
// listener itself when Accept fails.
func listenSCTPTest(t *testing.T) net.Listener {
	t.Helper()
	ln, err := diam.MultistreamListen("sctp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("SCTP is not available: %v", err)
	}
	return connAddrListener{Listener: ln, log: zap.NewNop()}
}

// withoutPreemption runs f, an SCTP connect, with SIGURG blocked. The Go runtime
// preempts goroutines with that signal; the kernel then starts the connect
// again, finds the association it has just made and returns EISCONN.
func withoutPreemption(t *testing.T, f func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var urg, old unix.Sigset_t
	bits := 8 * int(unsafe.Sizeof(urg.Val[0]))
	n := int(unix.SIGURG) - 1
	urg.Val[n/bits] |= 1 << (n % bits)
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &urg, &old); err != nil {
		t.Fatal(err)
	}
	defer unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil)
	f()
}

func TestConnAddrListenerSCTP(t *testing.T) {
	ln := listenSCTPTest(t)
	defer ln.Close()
	raddr, err := sctp.ResolveSCTPAddr("sctp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Bound to loopback: an unbound client offers every address of the host.
	laddr, err := sctp.ResolveSCTPAddr("sctp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var cli *sctp.SCTPConn
	withoutPreemption(t, func() { cli, err = sctp.DialSCTP("sctp", laddr, raddr) })
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, ok := conn.(diam.MultistreamConn); !ok {
		t.Fatalf("%T is not a diam.MultistreamConn", conn)
	}
	if _, ok := legacySCTPFD(conn); !ok {
		t.Error("DSCP marking cannot find the fd of the wrapped connection")
	}
	if err := applyDiameterDSCP(conn, 26); err != nil {
		t.Errorf("applyDiameterDSCP: %v", err)
	}
	want := conn.RemoteAddr().String()
	if host, port, err := net.SplitHostPort(want); err != nil || host != "127.0.0.1" || port == "0" {
		t.Fatalf("RemoteAddr() = %q, want 127.0.0.1 and a port", want)
	}
	if got := conn.LocalAddr().String(); got != raddr.String() {
		t.Errorf("LocalAddr() = %q, want %q", got, raddr)
	}
	if got := conn.RemoteAddr().Network(); got != "sctp" {
		t.Errorf("Network() = %q, want sctp", got)
	}

	// The lookup itself must survive a stack move at any depth.
	msc := conn.(*fixedAddrConn).MultistreamConn
	libraryNil := 0
	sweepDepths(func() {
		if got, err := sctpAddrs(msc, sctp.SCTP_GET_PEER_ADDRS); err != nil || got.String() != want {
			t.Errorf("sctpAddrs() = %v, %v, want %s", got, err, want)
		}
	})
	sweepDepths(func() {
		if msc.RemoteAddr() == nil {
			libraryNil++
		}
	})
	t.Logf("the library's own RemoteAddr() returned nil at %d of 200 depths", libraryNil)

	// The addresses stay usable after the association is gone.
	conn.Close()
	if got := conn.RemoteAddr().String(); got != want {
		t.Errorf("RemoteAddr() after Close = %q, want %q", got, want)
	}
}

// The first request on an association is answered whatever the stack depth of
// the handler that reads the peer address: no handler panics and closes the
// association. Each depth gets a new association, hence a fresh serve
// goroutine whose stack has not grown yet.
func TestFirstRequestOverSCTPIsAnsweredAtAnyDepth(t *testing.T) {
	ln := listenSCTPTest(t)
	var depth atomic.Int32
	srv := &diam.Server{Network: "sctp", Dict: dict.Default, Handler: diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		atDepth(int(depth.Load()), func() { _ = c.RemoteAddr().String() })
		m.Answer(diam.Success).WriteTo(c)
	})}
	go srv.Serve(ln) // owns ln, which stays open until the test process ends
	addr := ln.Addr().String()
	// Well above the kernel's initial SCTP retransmission timeout (3 s): under
	// load a first message is now and then retransmitted.
	const answerTimeout = 20 * time.Second

	for n := 0; n < 200; n++ {
		depth.Store(int32(n))
		answers := make(chan struct{}, 1)
		var cli diam.Conn
		var err error
		withoutPreemption(t, func() {
			cli, err = diam.DialNetworkBind("sctp", "127.0.0.1:0", addr,
				diam.HandlerFunc(func(diam.Conn, *diam.Message) { answers <- struct{}{} }), dict.Default)
		})
		if err != nil {
			t.Fatal(err)
		}
		req := diam.NewRequest(diam.DeviceWatchdog, 0, dict.Default)
		req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("peer.test.net"))
		req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
		if _, err := req.WriteTo(cli); err != nil {
			t.Fatalf("depth %d: %v", n, err)
		}
		select {
		case <-answers:
		case <-time.After(answerTimeout):
			t.Fatalf("depth %d: the first request got no answer", n)
		}
		cli.Close()
	}
}

func TestConnAddrListenerLeavesTCPAlone(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	cli, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	conn, err := connAddrListener{Listener: inner, log: zap.NewNop()}.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Errorf("Accept() = %T, want *net.TCPConn", conn)
	}
}

func TestConnAddrListenerLookupFailureIsNotNil(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	l := connAddrListener{log: zap.NewNop()}
	addr := l.lookup(a, sctp.SCTP_GET_PEER_ADDRS)
	if addr == nil {
		t.Fatal("lookup() = nil")
	}
	_ = addr.String()
}

func TestParseSCTPAddrs(t *testing.T) {
	v4 := func(ip string) []byte {
		b := make([]byte, unix.SizeofSockaddrInet4)
		binary.NativeEndian.PutUint16(b, unix.AF_INET)
		binary.BigEndian.PutUint16(b[2:], 3868)
		copy(b[4:], net.ParseIP(ip).To4())
		return b
	}
	v6 := make([]byte, unix.SizeofSockaddrInet6)
	binary.NativeEndian.PutUint16(v6, unix.AF_INET6)
	binary.BigEndian.PutUint16(v6[2:], 3868)
	copy(v6[8:], net.ParseIP("2001:db8::1"))

	tests := []struct {
		name string
		raw  []byte
		n    int
		want string // "" means an error
	}{
		{"one IPv4", v4("192.0.2.1"), 1, "192.0.2.1:3868"},
		{"multi-homed", append(v4("192.0.2.1"), v4("192.0.2.2")...), 2, "192.0.2.1/192.0.2.2:3868"},
		{"IPv4 and IPv6", append(v4("192.0.2.1"), v6...), 2, "192.0.2.1/[2001:db8::1]:3868"},
		{"no addresses", make([]byte, 64), 0, ""},
		{"unknown family", make([]byte, 64), 1, ""},
		{"truncated", v4("192.0.2.1")[:8], 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSCTPAddrs(tt.raw, tt.n)
			if tt.want == "" {
				if err == nil {
					t.Fatalf("got %v, want an error", got)
				}
				return
			}
			if err != nil || got.String() != tt.want {
				t.Fatalf("got %v, %v, want %s", got, err, tt.want)
			}
		})
	}
}
