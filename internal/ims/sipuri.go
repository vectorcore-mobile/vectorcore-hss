package ims

import (
	"strconv"
	"strings"
)

// SIPURIEqual compares two SIP or SIPS URIs by RFC 3261 §19.1.4 (TS 23.003
// §13.4: "SIP URI comparisons shall be performed as defined in IETF RFC 3261
// [26], clause 19.1.4"):
//
//   - "A SIP and SIPS URI are never equivalent."
//   - "Comparison of the userinfo of SIP and SIPS URIs is case-sensitive ...
//     Comparison of all other components of the URI is case-insensitive".
//   - "Characters other than those in the "reserved" set (see RFC 2396 [5])
//     are equivalent to their "%" HEX HEX encoding."
//   - "the user, password, host, and port components must match"; a missing
//     component does not match a present one (no default port).
//   - uri-parameters: "Any uri-parameter appearing in both URIs must match";
//     a user, ttl, method or maddr parameter in one URI only never matches,
//     and neither does transport ("The same is true for the
//     transport-parameter, ttl-parameter, user-parameter, and method
//     components"); "All other uri-parameters appearing in only one URI are
//     ignored".
//   - "URI header components are never ignored. Any present header component
//     MUST be present in both URIs and match". The per-header rules of
//     RFC 3261 §20 are not applied: header values must be equal after
//     unescaping (stricter, never a false match).
//
// A URI that is not sip: or sips: is compared as an exact string.
func SIPURIEqual(a, b string) bool {
	ua, okA := parseSIPURI(a)
	ub, okB := parseSIPURI(b)
	if !okA || !okB {
		return a == b
	}
	if ua.scheme != ub.scheme || ua.userinfo != ub.userinfo || ua.hostport != ub.hostport {
		return false
	}
	for name, va := range ua.params {
		if vb, ok := ub.params[name]; ok {
			if va != vb {
				return false
			}
		} else if sipParamMustMatch[name] {
			return false
		}
	}
	for name := range ub.params {
		if _, ok := ua.params[name]; !ok && sipParamMustMatch[name] {
			return false
		}
	}
	if len(ua.headers) != len(ub.headers) {
		return false
	}
	for name, va := range ua.headers {
		if vb, ok := ub.headers[name]; !ok || va != vb {
			return false
		}
	}
	return true
}

// sipParamMustMatch are the uri-parameters that never match when present in
// one URI only (RFC 3261 §19.1.4).
var sipParamMustMatch = map[string]bool{"user": true, "ttl": true, "method": true, "maddr": true, "transport": true}

type sipURI struct {
	scheme   string
	userinfo string // case-sensitive
	hostport string // lower case
	params   map[string]string
	headers  map[string]string
}

// parseSIPURI splits sip:[userinfo@]hostport[;params][?headers]. In the
// RFC 3261 §25.1 grammar "@" occurs unescaped only after the userinfo, and
// "?" not before the headers outside the userinfo.
func parseSIPURI(s string) (sipURI, bool) {
	colon := strings.IndexByte(s, ':')
	if colon < 0 {
		return sipURI{}, false
	}
	u := sipURI{scheme: strings.ToLower(s[:colon]), params: map[string]string{}, headers: map[string]string{}}
	if u.scheme != "sip" && u.scheme != "sips" {
		return sipURI{}, false
	}
	rest := s[colon+1:]
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		u.userinfo = sipUnescape(rest[:at])
		rest = rest[at+1:]
	}
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		for _, h := range strings.Split(rest[q+1:], "&") {
			name, value, _ := strings.Cut(h, "=")
			u.headers[strings.ToLower(sipUnescape(name))] = sipUnescape(value)
		}
		rest = rest[:q]
	}
	parts := strings.Split(rest, ";")
	u.hostport = strings.ToLower(parts[0])
	if u.hostport == "" {
		return sipURI{}, false
	}
	for _, p := range parts[1:] {
		name, value, _ := strings.Cut(p, "=")
		u.params[strings.ToLower(sipUnescape(name))] = strings.ToLower(sipUnescape(value))
	}
	return u, true
}

// sipUnescape decodes "%" HEX HEX of characters outside the RFC 2396
// "reserved" set (";" "/" "?" ":" "@" "&" "=" "+" "$" ","); escapes of
// reserved characters stay, in upper case.
func sipUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				c := byte(v)
				if strings.IndexByte(";/?:@&=+$,", c) >= 0 {
					b.WriteString("%" + strings.ToUpper(s[i+1:i+3]))
				} else {
					b.WriteByte(c)
				}
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
