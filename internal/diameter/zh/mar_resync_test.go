package zh

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/emakeev/milenage"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const (
	// TS 35.208 test set 1 (not a real subscriber).
	testKi   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	testOPc  = "cd63cb71954a9f4e48a5994e37a02baf"
	testIMSI = "001010000000001"
	testIMPI = testIMSI + "@ims.example.net"
)

// aucStore holds one AUC and records SQN resets.
type aucStore struct {
	repository.Repository
	auc    *models.AUC
	resets []int64
}

func newAUCStore(sqn int64) *aucStore {
	imsi := testIMSI
	return &aucStore{auc: &models.AUC{AUCID: 1, Ki: testKi, OPc: testOPc, AMF: "8000", IMSI: &imsi, SQN: sqn}}
}

func (s *aucStore) GetAUCByIMSI(_ context.Context, imsi string) (*models.AUC, error) {
	if imsi == testIMSI {
		c := *s.auc
		return &c, nil
	}
	return nil, repository.ErrNotFound
}

func (s *aucStore) AtomicGetAndIncrementSQN(_ context.Context, _ int, delta int64) (*models.AUC, error) {
	before := *s.auc
	s.auc.SQN += delta
	return &before, nil
}

func (s *aucStore) ResyncSQN(_ context.Context, _ int, sqn int64) error {
	s.resets = append(s.resets, sqn)
	s.auc.SQN = sqn
	return nil
}

type sqnPublisher struct {
	geored.NoopTypedPublisher
	sqns []int64
}

func (p *sqnPublisher) PublishSQNUpdate(_ int, sqn int64) { p.sqns = append(p.sqns, sqn) }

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
// §6.3.3), with MAC-S spoiled when bad is set.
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

// wireMAR is a BSF's MAR for a synchronization failure (TS 29.109 §4.2
// step 1), serialized and read back as the server reads it from the peer.
func wireMAR(t *testing.T, info []byte) *diam.Message {
	t.Helper()
	req := newZhMAR(testIMPI)
	req.AddAVP(diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDZh)),
	}}))
	if info != nil {
		req.NewAVP(avpSIPAuthDataItem, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpSIPAuthenticationScheme, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(schemeDigestAKAv1)),
			diam.NewAVP(avpSIPAuthorization, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(info)),
		}})
	}
	b, err := req.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatalf("read MAR: %v", err)
	}
	return m
}

// answerSQN returns the SQN of the MAA's challenge: AUTN = SQN xor AK || ...
func answerSQN(t *testing.T, ans *diam.Message) int64 {
	t.Helper()
	item, _ := ans.FindAVP(avpSIPAuthDataItem, Vendor3GPP)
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

func requireResultCode(t *testing.T, ans *diam.Message, want uint32) {
	t.Helper()
	rc, _ := ans.FindAVP(avp.ResultCode, 0)
	if rc == nil || uint32(rc.Data.(datatype.Unsigned32)) != want {
		t.Fatalf("Result-Code = %v, want %d", rc, want)
	}
}

func newResyncTest(t *testing.T, sqn int64) (*Handlers, *aucStore, *sqnPublisher) {
	t.Helper()
	store := newAUCStore(sqn)
	h := newZhTest(t, store)
	pub := &sqnPublisher{}
	h.WithGeored(pub)
	return h, store, pub
}

// The Zh dictionary lets a BSF's MAR be read from the wire at all.
func TestZhMARDecodesFromWire(t *testing.T) {
	newZhTest(t, nil)
	m := wireMAR(t, make([]byte, 30))
	var mar MAR
	if err := m.Unmarshal(&mar); err != nil {
		t.Fatal(err)
	}
	if mar.SIPAuthDataItem == nil || len(mar.SIPAuthDataItem.SIPAuthorization) != 30 {
		t.Fatalf("SIP-Authorization not decoded: %+v", mar.SIPAuthDataItem)
	}
}

// A MAR without synchronization failure: a vector, its SQN step published.
func TestZhMARPublishesSQN(t *testing.T) {
	h, store, pub := newResyncTest(t, 32*5)
	ans, err := h.MAR(nil, wireMAR(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	if len(store.resets) != 0 || len(pub.sqns) != 1 || pub.sqns[0] != 32*6 {
		t.Fatalf("resets %v, published %v; want none, [%d]", store.resets, pub.sqns, 32*6)
	}
}

// TS 29.109 §4.2 step 2 -> TS 33.203 -> TS 33.102 §6.3.5: a verified AUTS
// resets the SQN to SQN_MS + 100 and the vector is generated from it,
// DIAMETER_SUCCESS; both SQNs go to the other GeoRed nodes.
func TestZhMARResyncResetsSQN(t *testing.T) {
	h, store, pub := newResyncTest(t, 32*5)
	const sqnMS = int64(32*40 + 3)
	ans, err := h.MAR(nil, wireMAR(t, resyncInfo(t, sqnMS, false)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	if len(store.resets) != 1 || store.resets[0] != sqnMS+100 {
		t.Fatalf("SQN resets %v, want [%d]", store.resets, sqnMS+100)
	}
	if got := answerSQN(t, ans); got != sqnMS+100 {
		t.Fatalf("challenge SQN %d, want %d", got, sqnMS+100)
	}
	if len(pub.sqns) != 2 || pub.sqns[0] != sqnMS+100 || pub.sqns[1] != sqnMS+100+32 {
		t.Fatalf("published %v, want [%d %d]", pub.sqns, sqnMS+100, sqnMS+132)
	}
}

// AUTS that does not verify: no reset, a vector from the unchanged SQN.
func TestZhMARResyncBadMACS(t *testing.T) {
	h, store, _ := newResyncTest(t, 32*5)
	ans, err := h.MAR(nil, wireMAR(t, resyncInfo(t, 32*40, true)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	if len(store.resets) != 0 {
		t.Fatalf("SQN reset %v on a bad MAC-S", store.resets)
	}
	if got := answerSQN(t, ans); got != 32*5 {
		t.Fatalf("challenge SQN %d, want the unchanged %d", got, 32*5)
	}
}

// SIP-Authorization not 30 octets (TS 29.229 §6.3.11): RFC 6733
// DIAMETER_INVALID_AVP_VALUE with the AVP in Failed-AVP.
func TestZhMARResyncWrongLength(t *testing.T) {
	h, store, _ := newResyncTest(t, 32*5)
	ans, err := h.MAR(nil, wireMAR(t, make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.InvalidAVPValue)
	if f, _ := ans.FindAVP(avp.FailedAVP, 0); f == nil {
		t.Fatal("no Failed-AVP")
	}
	if len(store.resets) != 0 {
		t.Fatalf("SQN reset %v", store.resets)
	}
}
