package swx

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/emakeev/milenage"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// TS 33.402 §6.1, §8.2.2 step 4: the AMF separation bit is 1 for EAP-AKA' and
// 0 for EAP-AKA, whatever AMF the AUC has; MAC-A is calculated over it.
func TestMARSeparationBit(t *testing.T) {
	for _, c := range []struct {
		scheme, anid, stored string
		want                 []byte
	}{
		{schemeEAPAKA, "", "8000", []byte{0x00, 0x00}},
		{schemeEAPAKA, "", "0000", []byte{0x00, 0x00}},
		{schemeEAPAKAPrime, "WLAN", "8000", []byte{0x80, 0x00}},
		{schemeEAPAKAPrime, "WLAN", "0000", []byte{0x80, 0x00}},
	} {
		h, store := newMARHandlerWithStore(t, nil)
		store.auc.AMF = c.stored
		ans, err := h.MAR(nil, newMARRequest(testSWxIMSI, c.scheme, c.anid))
		if err != nil {
			t.Fatal(err)
		}
		requireSuccess(t, ans)
		var challenge []byte
		for _, a := range requireAuthDataItem(t, ans).AVP {
			if a.Code == avpSIPAuthenticate && a.VendorID == Vendor3GPP {
				challenge = []byte(a.Data.(datatype.OctetString))
			}
		}
		if len(challenge) != 32 {
			t.Fatalf("SIP-Authenticate has %d octets, want 32", len(challenge))
		}
		rand, autn := challenge[:16], challenge[16:]
		k, _ := hex.DecodeString(store.auc.Ki)
		opc, _ := hex.DecodeString(store.auc.OPc)
		_, ak, err := milenage.F2F5(k, rand, opc)
		if err != nil {
			t.Fatal(err)
		}
		sqn := make([]byte, 6)
		for i := range sqn {
			sqn[i] = autn[i] ^ ak[i]
		}
		macA, _, err := milenage.F1(k, sqn, rand, opc, c.want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(autn[6:8], c.want) || !bytes.Equal(autn[8:], macA) {
			t.Errorf("%s, AMF %s: AUTN %x, want AMF %x and MAC-A %x", c.scheme, c.stored, autn, c.want, macA)
		}
		if store.auc.AMF != c.stored {
			t.Errorf("stored AMF is now %s, want %s", store.auc.AMF, c.stored)
		}
	}
}
