package policy

import "testing"

// TS 29.214 §5.3.8.
func TestFilterRestriction(t *testing.T) {
	for _, fd := range []string{
		"permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000",
		"permit in 17 from 10.46.0.26 to 192.0.2.0/24 4000",
		"permit in 17 from any to 192.0.2.10 4000", "permit out ip from any to any",
		"permit out 17 from 2001:db8::1 4000 to 2001:db8:1::/64 5000", "",
	} {
		if r := FilterRestriction(fd); r != "" {
			t.Errorf("%q refused: %s", fd, r)
		}
	}
	for _, fd := range []string{
		"deny out 17 from 192.0.2.10 4000 to 10.46.0.26 5000",
		"permit out 17 from 192.0.2.10 4000 to assigned 5000", "permit in 17 from assigned to any",
		"permit out 17 from !192.0.2.10 to 10.46.0.26",
		"permit out 17 from 192.0.2.10 4000-4001 to 10.46.0.26 5000", "permit out 17 from 192.0.2.10 to 10.46.0.26 5000,5001",
		"permit out 6 from 192.0.2.10 80 to 10.46.0.26 5000 established", "permit out 6 from 192.0.2.10 to 10.46.0.26 frag",
	} {
		if FilterRestriction(fd) == "" {
			t.Errorf("%q accepted", fd)
		}
	}
}
