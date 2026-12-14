package cx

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

// resyncStore records SQN resets.
type resyncStore struct {
	*marStore
	resets []int64
}

func (s *resyncStore) ResyncSQN(_ context.Context, _ int, sqn int64) error {
	s.resets = append(s.resets, sqn)
	s.auc.SQN = sqn
	return nil
}

// sqnPublisher records the SQN updates sent to the other GeoRed nodes.
type sqnPublisher struct {
	geored.NoopTypedPublisher
	sqns []int64
}

func (p *sqnPublisher) PublishSQNUpdate(_ int, sqn int64) { p.sqns = append(p.sqns, sqn) }

func newResyncTest(t *testing.T) (*Handlers, *resyncStore, *sqnPublisher) {
	t.Helper()
	h, ms, _, _ := newMARTest(t, assignedSubscriber())
	store := &resyncStore{marStore: ms}
	h.store = store
	pub := &sqnPublisher{}
	h.pub = pub
	return h, store, pub
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sqnBytes(sqn int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(sqn))
	return b[2:]
}

// resyncInfo is RAND||AUTS as the USIM computes it for SQN_MS (TS 33.102
// §6.3.3: AUTS = SQN_MS xor AK* || MAC-S, f1* with AMF 0000), with the MAC-S
// spoiled when bad is set.
func resyncInfo(t *testing.T, sqnMS int64, bad bool) []byte {
	t.Helper()
	ki, opc := mustHex(t, testKi), mustHex(t, testOPc)
	rand := mustHex(t, "23553cbe9637a89d218ae64dae47bf35")
	sqn := sqnBytes(sqnMS)
	_, macS, err := milenage.F1(ki, sqn, rand, opc, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	akS, err := milenage.F5Star(ki, rand, opc)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte{}, rand...)
	for i := 0; i < 6; i++ {
		info = append(info, sqn[i]^akS[i])
	}
	info = append(info, macS...)
	if bad {
		info[29] ^= 0xff
	}
	return info
}

func resyncMAR(serverName string, info []byte) *diam.Message {
	req := newMARRequest(serverName, scscfPeer, false)
	for _, a := range req.AVP {
		if a.Code == avpSIPAuthDataItem {
			g := a.Data.(*diam.GroupedAVP)
			g.AVP = append(g.AVP, diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)))
		}
	}
	return req
}

// answerSQN returns the SQN of the MAA's challenge: AUTN = SQN xor AK || ...
func answerSQN(t *testing.T, ans *diam.Message) int64 {
	t.Helper()
	item := findCxAVP(ans, avpSIPAuthDataItem, Vendor3GPP)
	if item == nil {
		t.Fatal("MAA without SIP-Auth-Data-Item")
	}
	var auth []byte
	for _, c := range item.Data.(*diam.GroupedAVP).AVP {
		if c.Code == avpSIPAuthenticate {
			auth = []byte(c.Data.(datatype.OctetString))
		}
	}
	_, ak, err := milenage.F2F5(mustHex(t, testKi), auth[:16], mustHex(t, testOPc))
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	for i := 0; i < 6; i++ {
		b[2+i] = auth[16+i] ^ ak[i]
	}
	return int64(binary.BigEndian.Uint64(b))
}

// TS 29.228 §6.3.1 step 4, TS 33.102 §6.3.5: from the assigned S-CSCF, a
// verified AUTS resets the SQN to SQN_MS + 100 (as the S6a AIR) and the new
// vector is generated from it; both SQNs go to the other GeoRed nodes.
func TestMARResyncResetsSQN(t *testing.T) {
	h, store, pub := newResyncTest(t)
	store.auc.SQN = 32 * 5
	const sqnMS = int64(32*40 + 3)

	ans, err := h.MAR(nil, resyncMAR(scscfA, resyncInfo(t, sqnMS, false)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCodeSuccess(t, ans)
	if len(store.resets) != 1 || store.resets[0] != sqnMS+100 {
		t.Fatalf("SQN resets %v, want [%d]", store.resets, sqnMS+100)
	}
	if got := answerSQN(t, ans); got != sqnMS+100 {
		t.Fatalf("challenge SQN %d, want %d", got, sqnMS+100)
	}
	if want := []int64{sqnMS + 100, sqnMS + 132}; len(pub.sqns) != 2 || pub.sqns[0] != want[0] || pub.sqns[1] != want[1] {
		t.Fatalf("GeoRed SQNs %v, want %v", pub.sqns, want)
	}
	if store.updates != 0 {
		t.Fatal("S-CSCF data stored by a synchronisation failure MAR")
	}
}

// TS 33.102 §6.3.5 step 6: AUTS that does not verify resets nothing, and new
// vectors are still returned with DIAMETER_SUCCESS (operator decision).
func TestMARResyncBadMACKeepsSQN(t *testing.T) {
	h, store, pub := newResyncTest(t)
	store.auc.SQN = 32 * 5

	ans, err := h.MAR(nil, resyncMAR(scscfA, resyncInfo(t, 32*40, true)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCodeSuccess(t, ans)
	if len(store.resets) != 0 {
		t.Fatalf("SQN reset %v for an AUTS that does not verify", store.resets)
	}
	if got := answerSQN(t, ans); got != 32*5 {
		t.Fatalf("challenge SQN %d, want %d", got, 32*5)
	}
	if len(pub.sqns) != 1 || pub.sqns[0] != 32*6 {
		t.Fatalf("GeoRed SQNs %v, want [%d]", pub.sqns, 32*6)
	}
}

// Step 4 covers only the assigned S-CSCF; §6.3.1: "Exceptions to the cases
// specified here ... DIAMETER_UNABLE_TO_COMPLY. No authentication information
// shall be returned." Nothing changes.
func TestMARResyncFromOtherSCSCF(t *testing.T) {
	for _, stored := range []*string{strp(scscfA), nil} {
		h, store, pub := newResyncTest(t)
		store.sub.SCSCF = stored
		ans, err := h.MAR(nil, resyncMAR(scscfB, resyncInfo(t, 32*40, false)))
		if err != nil {
			t.Fatal(err)
		}
		requireResultCode(t, ans, diam.UnableToComply)
		if findCxAVP(ans, avpSIPAuthDataItem, Vendor3GPP) != nil {
			t.Fatal("authentication information returned")
		}
		if len(store.resets) != 0 || len(pub.sqns) != 0 || store.updates != 0 {
			t.Fatalf("resets %v, GeoRed %v, updates %d: want none", store.resets, pub.sqns, store.updates)
		}
	}
}

// TS 29.229 §6.3.11: 30 octets. Otherwise RFC 6733 §7.1.5
// DIAMETER_INVALID_AVP_VALUE with the AVP in Failed-AVP.
func TestMARResyncWrongLength(t *testing.T) {
	h, store, _ := newResyncTest(t)
	ans, err := h.MAR(nil, resyncMAR(scscfA, make([]byte, 29)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.InvalidAVPValue)
	failed := findCxAVP(ans, avp.FailedAVP, 0)
	if failed == nil {
		t.Fatal("no Failed-AVP")
	}
	inner := failed.Data.(*diam.GroupedAVP).AVP
	if len(inner) != 1 || inner[0].Code != avpSIPAuthorization || len(inner[0].Data.(datatype.OctetString)) != 29 {
		t.Fatalf("Failed-AVP = %v", inner)
	}
	if len(store.resets) != 0 {
		t.Fatal("SQN reset")
	}
}

// A normal MAR sends the moved-on SQN to the other GeoRed nodes.
func TestMARPublishesSQN(t *testing.T) {
	h, store, pub := newResyncTest(t)
	store.auc.SQN = 32 * 7
	if _, err := h.MAR(nil, newMARRequest(scscfA, scscfPeer, false)); err != nil {
		t.Fatal(err)
	}
	if len(pub.sqns) != 1 || pub.sqns[0] != 32*8 {
		t.Fatalf("GeoRed SQNs %v, want [%d]", pub.sqns, 32*8)
	}
}

func requireResultCode(t *testing.T, ans *diam.Message, want uint32) {
	t.Helper()
	rc := findCxAVP(ans, avp.ResultCode, 0)
	if rc == nil || uint32(rc.Data.(datatype.Unsigned32)) != want {
		t.Fatalf("Result-Code = %v, want %d", rc, want)
	}
}
