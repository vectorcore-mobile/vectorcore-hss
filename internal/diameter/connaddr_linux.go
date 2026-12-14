//go:build linux

package diameter

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"unsafe"

	"github.com/ishidawataru/sctp"
	"golang.org/x/sys/unix"
)

// sctpAddrsLen is the size of the address area, as in ishidawataru/sctp.
const sctpAddrsLen = 4096

// sctpAddrs reads the association's addresses with SCTP_GET_PEER_ADDRS or
// SCTP_GET_LOCAL_ADDRS. The kernel fills a struct sctp_getaddrs
// (linux/sctp.h): __s32 assoc_id, __u32 addr_num, then the packed sockaddrs.
func sctpAddrs(conn net.Conn, optname int) (*sctp.SCTPAddr, error) {
	fd, ok := legacySCTPFD(conn)
	if !ok {
		return nil, fmt.Errorf("%T has no SCTP file descriptor", conn)
	}
	// []uint32 for the alignment of the struct. The pointers are converted in
	// the Syscall6 argument list itself, the form package unsafe guarantees to
	// stay valid for the call.
	buf := make([]uint32, (8+sctpAddrsLen)/4)
	optlen := uint32(len(buf) * 4)
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.IPPROTO_SCTP, uintptr(optname),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&optlen)), 0)
	runtime.KeepAlive(conn)
	if errno != 0 {
		return nil, errno
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&buf[0])), len(buf)*4)
	return parseSCTPAddrs(raw[8:], int(buf[1]))
}

// parseSCTPAddrs decodes n packed sockaddr_in / sockaddr_in6.
func parseSCTPAddrs(b []byte, n int) (*sctp.SCTPAddr, error) {
	if n == 0 {
		return nil, fmt.Errorf("association has no addresses")
	}
	addr := &sctp.SCTPAddr{}
	for i := 0; i < n; i++ {
		if len(b) < 2 {
			return nil, fmt.Errorf("address %d of %d is truncated", i+1, n)
		}
		var size int
		family := binary.NativeEndian.Uint16(b)
		switch family {
		case unix.AF_INET:
			size = unix.SizeofSockaddrInet4
		case unix.AF_INET6:
			size = unix.SizeofSockaddrInet6
		default:
			return nil, fmt.Errorf("unknown address family %d", family)
		}
		if len(b) < size {
			return nil, fmt.Errorf("address %d of %d is truncated", i+1, n)
		}
		addr.Port = int(binary.BigEndian.Uint16(b[2:]))
		var ip net.IPAddr
		if family == unix.AF_INET {
			ip.IP = append(net.IP(nil), b[4:8]...)
		} else {
			ip.IP = append(net.IP(nil), b[8:24]...)
			if scope := binary.NativeEndian.Uint32(b[24:]); scope != 0 {
				if ifi, err := net.InterfaceByIndex(int(scope)); err == nil {
					ip.Zone = ifi.Name
				}
			}
		}
		addr.IPAddrs = append(addr.IPAddrs, ip)
		b = b[size:]
	}
	return addr, nil
}
