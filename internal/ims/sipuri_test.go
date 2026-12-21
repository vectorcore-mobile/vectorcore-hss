package ims

import "testing"

// RFC 3261 §19.1.4, with the equivalent and non-equivalent sets given there
// (host names replaced by example ones).
func TestSIPURIEqual(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"sip:%61lice@atlanta.example.com;transport=TCP", "sip:alice@AtLanTa.example.CoM;Transport=tcp", true},
		{"sip:carol@chicago.example.com", "sip:carol@chicago.example.com;newparam=5", true},
		{"sip:carol@chicago.example.com", "sip:carol@chicago.example.com;security=on", true},
		{"sip:biloxi.example.com;transport=tcp;method=REGISTER?to=sip:bob%40biloxi.example.com",
			"sip:biloxi.example.com;method=REGISTER;transport=tcp?to=sip:bob%40biloxi.example.com", true},
		{"sip:alice@atlanta.example.com?subject=project%20x&priority=urgent",
			"sip:alice@atlanta.example.com?priority=urgent&subject=project%20x", true},
		{"SIP:ALICE@AtLanTa.example.CoM;Transport=udp", "sip:alice@AtLanTa.example.CoM;Transport=UDP", false},
		{"sip:bob@biloxi.example.com", "sip:bob@biloxi.example.com:5060", false},
		{"sip:bob@biloxi.example.com", "sip:bob@biloxi.example.com;transport=udp", false},
		{"sip:bob@biloxi.example.com", "sip:bob@biloxi.example.com:6000;transport=tcp", false},
		{"sip:carol@chicago.example.com", "sip:carol@chicago.example.com?Subject=next%20meeting", false},
		{"sip:bob@phone21.example.com", "sip:bob@192.0.2.4", false},
		{"sip:carol@chicago.example.com;security=on", "sip:carol@chicago.example.com;security=off", false},
		{"sip:as.example.com", "sips:as.example.com", false},
		{"sip:as.example.com", "sip:as.example.com;maddr=192.0.2.1", false},
		{"sip:as.example.com;lr", "sip:AS.example.com", true},
		{"tel:+15550100", "tel:+15550100", true},
		{"tel:+15550100", "TEL:+15550100", false},
	} {
		if got := SIPURIEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("SIPURIEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
		if got := SIPURIEqual(tc.b, tc.a); got != tc.want {
			t.Errorf("SIPURIEqual(%q, %q) = %v, want %v", tc.b, tc.a, got, tc.want)
		}
	}
}
