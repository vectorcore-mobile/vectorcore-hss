package sbi

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/url"
	"regexp"
)

// NewNFInstanceID returns a random RFC 4122 version 4 UUID string.
func NewNFInstanceID() string {
	var b [16]byte
	rand.Read(b[:]) //nolint:errcheck // crypto/rand.Read is expected to succeed on supported platforms
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ResolveAdvertiseIP picks the IPv4 address advertised to the NRF in the NF
// profile. Preference order:
//  1. advertise, when it is a concrete IPv4 address
//  2. bind, when it is a concrete IPv4 address
//  3. the local source address the kernel selects to reach the NRF host
//  4. 127.0.0.1
func ResolveAdvertiseIP(advertise, bind, nrfAddress string) string {
	if ip := concreteIPv4(advertise); ip != "" {
		return ip
	}
	if ip := concreteIPv4(bind); ip != "" {
		return ip
	}
	if ip := sourceIPv4Toward(nrfHostPort(nrfAddress)); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func concreteIPv4(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ""
}

// nrfHostPort extracts host:port from an NRF base URL such as
// "http://10.0.0.5:7777". A missing port defaults from the scheme.
func nrfHostPort(nrfAddress string) string {
	u, err := url.Parse(nrfAddress)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// sourceIPv4Toward returns the local IPv4 address used to route to target.
// The UDP dial sends no packets; it only performs a route lookup.
func sourceIPv4Toward(target string) string {
	if target == "" {
		return ""
	}
	conn, err := net.Dial("udp4", target)
	if err != nil {
		return ""
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return ""
	}
	return concreteIPv4(addr.IP.String())
}

// AdvertisedFQDN is the configured name if our server has TLS, else empty: a
// consumer without TLS may use the name too (TS 29.510 table 6.2.6.2.4-1
// NOTE 1), and would then depend on DNS where it does not today.
func AdvertisedFQDN(certFile, fqdn string) string {
	if SchemeFromTLS(certFile) != "https" {
		return ""
	}
	return fqdn
}

// IsUUIDv4 reports whether id has the form of an NF instance ID. TS 29.571
// §5.3.2: it "shall be a Universally Unique Identifier (UUID) version 4, as
// described in IETF RFC 4122".
func IsUUIDv4(id string) bool { return uuidV4.MatchString(id) }

var uuidV4 = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)

// SchemeFromTLS returns the SBI scheme implied by the TLS settings.
func SchemeFromTLS(certFile string) string {
	if certFile != "" {
		return "https"
	}
	return "http"
}
