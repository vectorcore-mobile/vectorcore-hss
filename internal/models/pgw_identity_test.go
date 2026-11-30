package models

import "testing"

func TestPGWIdentityAPNKey(t *testing.T) {
	for in, want := range map[string]string{
		"ims":                            "ims",
		" IMS ":                          "ims",
		"ims.mnc435.mcc311.gprs":         "ims",
		"IMS.MNC435.MCC311.GPRS.":        "ims",
		"corp.example.mnc01.mcc001.gprs": "corp.example",
		"foo.gprs":                       "foo.gprs",
		"internet":                       "internet",
	} {
		if got := PGWIdentityAPNKey(in); got != want {
			t.Errorf("PGWIdentityAPNKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPGWIdentityHasIdentity(t *testing.T) {
	s := func(v string) *string { return &v }
	var nilRec *PGWIdentity
	if nilRec.HasIdentity() || (&PGWIdentity{MIPHomeAgentRealm: s("r")}).HasIdentity() ||
		(&PGWIdentity{MIPHomeAgentHost: s("  ")}).HasIdentity() {
		t.Fatal("HasIdentity true without host or address")
	}
	if !(&PGWIdentity{MIPHomeAgentHost: s("pgw")}).HasIdentity() || !(&PGWIdentity{MIPHomeAgentIPv6: s("::1")}).HasIdentity() {
		t.Fatal("HasIdentity false with host/address")
	}
}

func TestPGWIdentitySameIdentity(t *testing.T) {
	s := func(v string) *string { return &v }
	a := &PGWIdentity{MIPHomeAgentHost: s("PGW1.epc"), MIPHomeAgentIPv4: s("10.0.0.1"), Source: PGWIdentitySourceS6aNOR}
	b := &PGWIdentity{MIPHomeAgentHost: s(" pgw1.epc"), MIPHomeAgentIPv4: s("10.0.0.1"), Source: PGWIdentitySourceSWxPGWUpdate}
	if !a.SameIdentity(b) {
		t.Fatal("same PGW (case/space/source differ) reported different")
	}
	b.MIPHomeAgentIPv4 = s("10.0.0.2")
	if a.SameIdentity(b) {
		t.Fatal("different address reported same")
	}
	var n *PGWIdentity
	if a.SameIdentity(n) || !n.SameIdentity(nil) {
		t.Fatal("nil handling")
	}
}
