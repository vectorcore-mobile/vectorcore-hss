package swx

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/emakeev/milenage"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
)

func (s *swxMARStore) ResyncSQN(_ context.Context, _ int, sqn int64) error {
	s.auc.SQN = sqn
	return nil
}

type sqnPublisher struct {
	geored.NoopTypedPublisher
	sqns []int64
}

func (p *sqnPublisher) PublishSQNUpdate(_ int, sqn int64) { p.sqns = append(p.sqns, sqn) }

// resyncMAR is a MAR after a synchronisation failure, with RAND||AUTS as the
// USIM computes it for sqnMS (TS 33.102 §6.3.3).
func resyncMAR(t *testing.T, s *swxMARStore, sqnMS int64, spoil bool) *diam.Message {
	t.Helper()
	ki, _ := hex.DecodeString(s.auc.Ki)
	opc, _ := hex.DecodeString(s.auc.OPc)
	rand, _ := hex.DecodeString("23553cbe9637a89d218ae64dae47bf35")
	sqn := binary.BigEndian.AppendUint64(nil, uint64(sqnMS))[2:]
	_, macS, err := milenage.F1(ki, sqn, rand, opc, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	ak, err := milenage.F5Star(ki, rand, opc)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte{}, rand...)
	for i := range sqn {
		info = append(info, sqn[i]^ak[i])
	}
	info = append(info, macS...)
	if spoil {
		info[29] ^= 0xff
	}
	return marWithAuthorization(info)
}

func marWithAuthorization(info []byte) *diam.Message {
	msg := newMARRequest(testSWxIMSI, schemeEAPAKA, "")
	for _, a := range msg.AVP {
		if a.Code == avpSIPAuthDataItem {
			a.Data.(*diam.GroupedAVP).AVP = append(a.Data.(*diam.GroupedAVP).AVP,
				diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)))
		}
	}
	return msg
}

// challengeSQN is the SQN in the AUTN of the MAA: SQN xor AK || ...
func challengeSQN(t *testing.T, s *swxMARStore, ans *diam.Message) int64 {
	t.Helper()
	ki, _ := hex.DecodeString(s.auc.Ki)
	opc, _ := hex.DecodeString(s.auc.OPc)
	for _, c := range requireAuthDataItem(t, ans).AVP {
		if c.Code != avpSIPAuthenticate {
			continue
		}
		auth := []byte(c.Data.(datatype.OctetString))
		_, ak, err := milenage.F2F5(ki, auth[:16], opc)
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 8)
		for i := range ak {
			b[2+i] = auth[16+i] ^ ak[i]
		}
		return int64(binary.BigEndian.Uint64(b))
	}
	t.Fatal("no SIP-Authenticate")
	return 0
}

// TS 29.273 §8.1.2.1.2 step 6, TS 33.102 §6.3.5: a verified AUTS resets SQN_HE
// to SQN_MS; one that does not verify leaves it. A vector is returned both
// times, and the GeoRed peers get a value above its SQN.
func TestMARSynchronisationFailure(t *testing.T) {
	const sqnHE, sqnMS = int64(32 * 5), int64(32*40 + 3)
	for name, c := range map[string]struct {
		spoil bool
		want  int64
	}{"AUTS verifies": {false, sqnMS + 32}, "AUTS does not verify": {true, sqnHE + 32}} {
		t.Run(name, func(t *testing.T) {
			h, store := newMARHandlerWithStore(t, nil)
			pub := &sqnPublisher{}
			h.WithGeored(pub)
			store.auc.SQN = sqnHE
			ans, err := h.MAR(nil, resyncMAR(t, store, sqnMS, c.spoil))
			if err != nil {
				t.Fatal(err)
			}
			requireSuccess(t, ans)
			if got := challengeSQN(t, store, ans); got != c.want || store.auc.SQN != c.want {
				t.Errorf("challenge SQN %d, stored %d, want %d", got, store.auc.SQN, c.want)
			}
			if len(pub.sqns) != 1 || pub.sqns[0] != c.want+32 {
				t.Errorf("GeoRed SQNs %v, want [%d]", pub.sqns, c.want+32)
			}
		})
	}
}

func TestMARSIPAuthorizationWrongLength(t *testing.T) {
	h, store := newMARHandlerWithStore(t, nil)
	ans, err := h.MAR(nil, marWithAuthorization(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if rc := resultOf(t, ans); rc != diam.InvalidAVPValue {
		t.Errorf("result %d, want %d", rc, diam.InvalidAVPValue)
	}
	if f, _ := ans.FindAVP(avp.FailedAVP, 0); f == nil {
		t.Error("no Failed-AVP")
	}
	if store.auc.SQN != 0 {
		t.Errorf("SQN %d", store.auc.SQN)
	}
}
