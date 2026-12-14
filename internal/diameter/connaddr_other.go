//go:build !linux

package diameter

import (
	"fmt"
	"net"
	"runtime"

	"github.com/ishidawataru/sctp"
)

func sctpAddrs(net.Conn, int) (*sctp.SCTPAddr, error) {
	return nil, fmt.Errorf("SCTP is not supported on %s", runtime.GOOS)
}
