package diameter

import (
	"net"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/ishidawataru/sctp"
	"go.uber.org/zap"
)

// connAddrListener gives every accepted SCTP connection fixed addresses, read
// once at accept (HSS-30).
//
// ishidawataru/sctp's RemoteAddr/LocalAddr pass the address of a stack
// variable as a uintptr through an ordinary Go function. If the goroutine's
// stack grows in that call, the variable moves, the kernel writes to the old
// stack, and the method returns a nil net.Addr. Calling String() on it panics,
// and go-diameter recovers a handler panic by closing the connection.
type connAddrListener struct {
	net.Listener
	log *zap.Logger
}

func (l connAddrListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	msc, ok := conn.(diam.MultistreamConn)
	if !ok {
		return conn, nil // TCP: the net package keeps the addresses itself
	}
	return &fixedAddrConn{
		MultistreamConn: msc,
		remote:          l.lookup(msc, sctp.SCTP_GET_PEER_ADDRS),
		local:           l.lookup(msc, sctp.SCTP_GET_LOCAL_ADDRS),
	}, nil
}

// lookup never returns nil: an association that is already gone gets an empty
// address, so that callers can always use the result.
func (l connAddrListener) lookup(conn net.Conn, optname int) net.Addr {
	addr, err := sctpAddrs(conn, optname)
	if err != nil {
		l.log.Warn("diameter: SCTP address lookup failed", zap.Int("optname", optname), zap.Error(err))
		return &sctp.SCTPAddr{}
	}
	return addr
}

// fixedAddrConn is an SCTP connection with the addresses read at accept. It
// embeds the interface so that go-diameter still sees a MultistreamConn.
type fixedAddrConn struct {
	diam.MultistreamConn
	remote, local net.Addr
}

func (c *fixedAddrConn) RemoteAddr() net.Addr { return c.remote }
func (c *fixedAddrConn) LocalAddr() net.Addr  { return c.local }
