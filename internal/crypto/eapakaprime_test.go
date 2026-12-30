package crypto

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The four cases of RFC 5448 Appendix C.
var rfc5448Vectors = []struct {
	identity, network, autn, ik, ck string
	ckPrime, ikPrime, kAut, emsk    string
}{
	{
		"0555444333222111", "WLAN", "bb52e91c747ac3ab2a5c23d15ee351d5",
		"9744871ad32bf9bbd1dd5ce54e3e2e5a", "5349fbe098649f948f5d2e973a81c00f",
		"0093962d0dd84aa5684b045c9edffa04", "ccfc230ca74fcc96c0a5d61164f5a76c",
		"0842ea722ff6835bfa2032499fc3ec23c2f0e388b4f07543ffc677f1696d71ea",
		"f861703cd775590e16c7679ea3874ada866311de290764d760cf76df647ea01c313f69924bdd7650ca9bac141ea075c4ef9e8029c0e290cdbad5638b63bc23fb",
	},
	{
		"0555444333222111", "HRPD", "bb52e91c747ac3ab2a5c23d15ee351d5",
		"9744871ad32bf9bbd1dd5ce54e3e2e5a", "5349fbe098649f948f5d2e973a81c00f",
		"3820f0277fa5f77732b1fb1d90c1a0da", "db94a0ab557ef6c9ab48619ca05b9a9f",
		"5b4acaef62c6ebb8882b2f3d534c4b35277337a00184f20ff25d224c04be2afd",
		"c891d5f20f148a1007553e2dea555c9cb672e9675f4a66b4bafa027379f93aee539a5979d0a0042b9d2ae28bed3b17a31dc8ab75072b80bd0c1da612466e402c",
	},
	{
		"0555444333222111", "WLAN", "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
		"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0", "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
		"cd4c8e5c68f57dd1d7d7dfd0c538e577", "3ece6b705dbbf7dfc459a11280c65524",
		"c40700e7722483ae3dc7139eb0b88bb558cb3081eccd057f9207d1286ee7dd53",
		"724de00bdb9e568187be3fe746114557d5018779537ee37f4d3c6c738cb97b9dc651bc19bfadc344ffe2b52ca78bd8316b51dacc5f2b1440cb9515521cc7ba23",
	},
	{
		"0555444333222111", "HRPD", "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
		"b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0", "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0",
		"8310a71ce6f754889613da8f64d5fb46", "5adf14360ae838192db23f6fcb7f8c76",
		"3e1d2aa4e677025cfd862a4be18361a13a645765571463df833a9759e8099879",
		"7fb56813838adafa99d140c2f198f6dacebfb6afee444961105402b508c7f363352cb2919644b50463e6a69354150147ae09cbc54b8a651d8787a6893ed8536d",
	},
}

func TestEAPAKAPrimeRFC5448(t *testing.T) {
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, v := range rfc5448Vectors {
		ckPrime, ikPrime, err := DeriveEAPAKAPrimeKeys(h(v.ck), h(v.ik), v.network, h(v.autn)[:6])
		if err != nil || !bytes.Equal(ckPrime, h(v.ckPrime)) || !bytes.Equal(ikPrime, h(v.ikPrime)) {
			t.Errorf("case %d: CK' %x IK' %x %v", i+1, ckPrime, ikPrime, err)
		}
		kAut, emsk, err := EAPAKAPrimeKeys(h(v.ckPrime), h(v.ikPrime), v.identity)
		if err != nil || !bytes.Equal(kAut, h(v.kAut)) || !bytes.Equal(emsk, h(v.emsk)) {
			t.Errorf("case %d: K_aut %x EMSK %x %v", i+1, kAut, emsk, err)
		}
	}
}

func TestEAPAKAPrimeKeysBadInput(t *testing.T) {
	k := make([]byte, 16)
	for _, tc := range []struct {
		ck, ik []byte
		id     string
	}{{k[:15], k, "1"}, {k, nil, "1"}, {k, k, ""}} {
		if _, _, err := EAPAKAPrimeKeys(tc.ck, tc.ik, tc.id); err == nil {
			t.Errorf("%d %d %q accepted", len(tc.ck), len(tc.ik), tc.id)
		}
	}
}

// RFC 4231 test case 2, truncated to 128 bits.
func TestEAPAKAPrimeMAC(t *testing.T) {
	got := hex.EncodeToString(EAPAKAPrimeMAC([]byte("Jefe"), []byte("what do ya want for nothing?")))
	if got != "5bdcc146bf60754e6a042426089575c7" {
		t.Error(got)
	}
}
