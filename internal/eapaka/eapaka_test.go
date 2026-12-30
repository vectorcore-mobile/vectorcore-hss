package eapaka

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
)

// RAND, AUTN, K_aut and RES of RFC 5448 Appendix C case 1. The packets were
// calculated separately, in Python.
const (
	tRand  = "81e92b6c0ee0e12ebceba8d92a99dfa5"
	tAutn  = "bb52e91c747ac3ab2a5c23d15ee351d5"
	tKaut  = "0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea"
	tRES   = "28d7b0f2a2ec3de5"
	tSNN   = "5G:mnc001.mcc001.3gppnetwork.org"
	tChall = "0107006c320100000105000081e92b6c0ee0e12ebceba8d92a99dfa502050000bb52e91c747ac3ab2a5c23d15ee351d5180100011709002035473a6d6e633030312e6d63633030312e336770706e6574776f726b2e6f72670b050000f08e7d47d0197ad617ea35b8f5386ecf"
	tResp  = "02070028320100000303004028d7b0f2a2ec3de50b0500004eaf0df65538c699636f896fb8643a65"
)

func unhex(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func TestRequests(t *testing.T) {
	got, err := Challenge(7, unhex(tRand), unhex(tAutn), tSNN, unhex(tKaut))
	if err != nil || hex.EncodeToString(got) != tChall {
		t.Errorf("challenge %x %v", got, err)
	}
	// 5 bytes of name: padded with 3 zeros, length 3 words, actual length 5.
	got, _ = Challenge(1, unhex(tRand), unhex(tAutn), "5G:NS", unhex(tKaut))
	if !bytes.Contains(got, unhex("17030005 35473a4e53000000 0b050000")) {
		t.Errorf("padding of the name: %x", got)
	}
	if got := hex.EncodeToString(Notification(9, GeneralFailure)); got != "0109000c320c00000c014000" {
		t.Error("notification", got)
	}
	if s, f := hex.EncodeToString(Success(3)), hex.EncodeToString(Failure(4)); s != "03030004" || f != "04040004" {
		t.Error(s, f)
	}
	for _, name := range []string{"", strings.Repeat("x", 1001)} {
		if _, err := Challenge(1, unhex(tRand), unhex(tAutn), name, unhex(tKaut)); err == nil {
			t.Errorf("name of %d bytes accepted", len(name))
		}
	}
	if _, err := Challenge(1, unhex(tRand)[1:], unhex(tAutn), tSNN, unhex(tKaut)); err == nil {
		t.Error("short RAND accepted")
	}
}

func check(t *testing.T, packet []byte) error {
	t.Helper()
	r, err := Parse(packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Decode(); err != nil {
		return err
	}
	return r.CheckChallengeResponse(unhex(tKaut), unhex(tRES))
}

func TestChallengeResponse(t *testing.T) {
	for _, extra := range []string{"", "0000"} { // padding of the lower layer
		r, err := Parse(unhex(tResp + extra))
		if err != nil || r.ID != 7 || r.Type != TypeAKAPrime {
			t.Fatalf("%+v %v", r, err)
		}
		if err := check(t, unhex(tResp+extra)); err != nil {
			t.Error(err)
		}
	}
	// Every changed byte after the header is found.
	for i := 4; i < len(tResp)/2; i++ {
		p := unhex(tResp)
		p[i] ^= 1
		reserved := i == 22 || i == 23 // of AT_MAC: "ignored on reception"
		if err := check(t, p); (err == nil) != reserved {
			t.Errorf("byte %d: %v", i, err)
		}
	}
	k := unhex(tKaut)
	res := attribute(atRes, 64, unhex(tRES))
	for name, tc := range map[string]struct {
		p  []byte
		ok bool
	}{
		"other order":              {respond(SubtypeChallenge, k, attribute(200, 1, nil), res), true},
		"empty checkcode":          {respond(SubtypeChallenge, k, res, attribute(atCheckcode, 0, nil)), true},
		"encrypted attributes":     {respond(SubtypeChallenge, k, res, attribute(atIV, 0, make([]byte, 16)), attribute(atEncrData, 0, make([]byte, 16))), true},
		"checkcode":                {respond(SubtypeChallenge, k, res, attribute(atCheckcode, 0, make([]byte, 32))), false},
		"AT_KDF 1 with RES":        {respond(SubtypeChallenge, k, res, attribute(atKDF, 1, nil)), false},
		"AT_KDF 2 alone":           {respond(SubtypeChallenge, nil, attribute(atKDF, 2, nil)), false},
		"AT_RESULT_IND not asked":  {respond(SubtypeChallenge, k, res, attribute(atResultInd, 0, nil)), false},
		"no RES":                   {respond(SubtypeChallenge, k), false},
		"RES of 32 bits":           {respond(SubtypeChallenge, k, attribute(atRes, 32, unhex(tRES)[:4])), false},
		"RES with a wrong length":  {respond(SubtypeChallenge, k, attribute(atRes, 32, unhex(tRES))), false},
		"RES too long":             {respond(SubtypeChallenge, k, attribute(atRes, 64, append(unhex(tRES), 0, 0, 0, 0))), false},
		"RES twice":                {respond(SubtypeChallenge, k, res, res), false},
		"no MAC":                   {respond(SubtypeChallenge, nil, res), false},
		"short MAC":                {respond(SubtypeChallenge, nil, res, attribute(atMAC, 0, make([]byte, 12))), false},
		"MAC with another key":     {respond(SubtypeChallenge, k[1:], res), false},
		"not skippable, not known": {respond(SubtypeChallenge, k, res, attribute(99, 0, nil)), false},
		"AT_KDF_INPUT":             {respond(SubtypeChallenge, k, res, attribute(atKDFInput, 0, nil)), false},
		"another subtype":          {respond(SubtypeNotification, k, res), false},
	} {
		if err := check(t, tc.p); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func respond(subtype byte, kAut []byte, attributes ...[]byte) []byte {
	return build(CodeResponse, 7, subtype, kAut, attributes...)
}

func TestParseErrors(t *testing.T) {
	for name, p := range map[string]string{
		"empty": "", "header only": "02070004", "request": "0107000632010000",
		"length too large": "0207000932010000", "length too small": "0207000332010000",
	} {
		if _, err := Parse(unhex(p)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, p := range map[string]string{
		"nak": "020700060332", "no subtype": "0207000532", "EAP-AKA": "0207000817010000",
		"cut attribute": "0207000b32010000 030100", "length 0": "0207000c32010000 03000000", "length too large": "0207000c32010000 03020000",
	} {
		r, err := Parse(unhex(p))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := r.Decode(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAUTS(t *testing.T) {
	auts := "0102030405060708090a0b0c0d0e"
	at := func(s string) []byte { return append([]byte{atAuts, byte(len(unhex(s))/4 + 1), 1, 2}, unhex(s)...) }
	good := at("030405060708090a0b0c0d0e")
	if hex.EncodeToString(good[2:]) != auts {
		t.Fatal("test data")
	}
	for name, tc := range map[string]struct {
		p  []byte
		ok bool
	}{
		"plain":           {respond(SubtypeSynchronizationFailure, nil, good), true},
		"with our AT_KDF": {respond(SubtypeSynchronizationFailure, nil, good, attribute(atKDF, 1, nil)), true},
		"another AT_KDF":  {respond(SubtypeSynchronizationFailure, nil, good, attribute(atKDF, 2, nil)), false},
		"with a MAC":      {respond(SubtypeSynchronizationFailure, unhex(tKaut), good), false},
		"no AUTS":         {respond(SubtypeSynchronizationFailure, nil), false},
		"short AUTS":      {respond(SubtypeSynchronizationFailure, nil, at("0304050607080900")), false},
		"another subtype": {respond(SubtypeChallenge, nil, good), false},
	} {
		r, err := Parse(tc.p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Decode(); err != nil {
			t.Fatal(name, err)
		}
		got, err := r.AUTS()
		if (err == nil) != tc.ok || tc.ok && hex.EncodeToString(got) != auts {
			t.Errorf("%s: %x %v", name, got, err)
		}
	}
}

// Nothing a UE sends may crash the server or, without K_aut, be accepted.
func FuzzResponse(f *testing.F) {
	f.Add(unhex(tResp))
	f.Add(unhex(tChall))
	f.Add(respond(SubtypeSynchronizationFailure, nil, attribute(atAuts, 0, make([]byte, 12))))
	f.Add(respond(SubtypeClientError, nil, attribute(atClientErrorCode, 0, nil)))
	f.Fuzz(func(t *testing.T, p []byte) {
		r, err := Parse(p)
		if err != nil {
			return
		}
		if _, err := r.Decode(); err != nil {
			return
		}
		r.AUTS()
		if err := r.CheckChallengeResponse(make([]byte, 32), make([]byte, 8)); err == nil {
			// Only with the right MAC for that key.
			if want := crypto.EAPAKAPrimeMAC(make([]byte, 32), zeroMAC(r)); !bytes.Equal(want, r.value(atMAC)[2:]) {
				t.Errorf("accepted: %x", p)
			}
		}
	})
}

func zeroMAC(r *Response) []byte {
	p := append([]byte(nil), r.packet...)
	s := r.attributes[atMAC]
	clear(p[s.from:s.to])
	return p
}
