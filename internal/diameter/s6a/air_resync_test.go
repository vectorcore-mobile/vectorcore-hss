package s6a

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/emakeev/milenage"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// aucStore adds one AUC to s6aTestStore, with the SQN as the real store
// handles it. TS 35.207 test set 1.
type aucStore struct {
	*s6aTestStore
	auc models.AUC
}

func (s *aucStore) GetAUCByIMSI(context.Context, string) (*models.AUC, error) {
	c := s.auc
	return &c, nil
}

func (s *aucStore) AtomicGetAndIncrementSQN(_ context.Context, _ int, delta int64) (*models.AUC, error) {
	s.auc.SQN += delta
	c := s.auc
	return &c, nil
}

func (s *aucStore) ResyncSQN(_ context.Context, _ int, sqn int64) error {
	s.auc.SQN = sqn
	return nil
}

type airConn struct{ diam.Conn }

func (airConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

type airPublisher struct {
	geored.NoopTypedPublisher
	sqns []int64
}

func (p *airPublisher) PublishSQNUpdate(_ int, sqn int64) { p.sqns = append(p.sqns, sqn) }

// TS 29.272 §5.2.3.1.3 -> TS 33.102 §6.3.5: a verified AUTS resets SQN_HE to
// SQN_MS; one that does not verify leaves it. Vectors are returned both times.
func TestAIRResynchronisation(t *testing.T) {
	const imsi = "001010000000001"
	const sqnHE, sqnMS = int64(32 * 5), int64(32*40 + 3)
	ki, _ := hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ := hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	rand, _ := hex.DecodeString("23553cbe9637a89d218ae64dae47bf35")
	sqn := binary.BigEndian.AppendUint64(nil, uint64(sqnMS))[2:]
	_, macS, err := milenage.F1(ki, sqn, rand, opc, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	akS, err := milenage.F5Star(ki, rand, opc)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte{}, rand...)
	for i := range sqn {
		info = append(info, sqn[i]^akS[i])
	}
	info = append(info, macS...)
	spoiled := append([]byte{}, info...)
	spoiled[29] ^= 0xff

	for name, c := range map[string]struct {
		info []byte
		base int64
	}{"AUTS verifies": {info, sqnMS}, "AUTS does not verify": {spoiled, sqnHE}} {
		t.Run(name, func(t *testing.T) {
			store := &aucStore{&s6aTestStore{sub: &models.Subscriber{IMSI: imsi}}, models.AUC{
				AUCID: 1, Ki: hex.EncodeToString(ki), OPc: hex.EncodeToString(opc), AMF: "8000", SQN: sqnHE}}
			h := newS6aTestHandlers(store)
			pub := &airPublisher{}
			h.WithGeored(pub)

			req := diam.NewRequest(diam.AuthenticationInformation, AppIDS6a, dict.Default)
			req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("air;1"))
			req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
			req.NewAVP(avp.VisitedPLMNID, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString([]byte{0x00, 0xf1, 0x10}))
			req.NewAVP(avp.RequestedEUTRANAuthenticationInfo, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.NumberOfRequestedVectors, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(2)),
				diam.NewAVP(avp.ResynchronizationInfo, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(c.info)),
			}})
			ans, err := h.air(airConn{}, req)
			if err != nil {
				t.Fatal(err)
			}
			if rc, _ := ans.FindAVP(avp.ResultCode, 0); rc == nil || rc.Data.(datatype.Unsigned32) != diam.Success {
				t.Fatalf("Result-Code %v", rc)
			}
			autns, err := ans.FindAVPsWithPath([]interface{}{avp.AuthenticationInfo, avp.EUTRANVector, avp.AUTN}, Vendor3GPP)
			if err != nil || len(autns) != 2 {
				t.Fatalf("%d vectors, %v", len(autns), err)
			}
			rands, _ := ans.FindAVPsWithPath([]interface{}{avp.AuthenticationInfo, avp.EUTRANVector, avp.RAND}, Vendor3GPP)
			for i := range autns {
				_, ak, err := milenage.F2F5(ki, []byte(rands[i].Data.(datatype.OctetString)), opc)
				if err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 8)
				for n := range ak {
					b[2+n] = autns[i].Data.(datatype.OctetString)[n] ^ ak[n]
				}
				if got, want := int64(binary.BigEndian.Uint64(b)), c.base+int64(i+1)*32; got != want {
					t.Errorf("vector %d: SQN %d, want %d", i+1, got, want)
				}
			}
			if want := c.base + 64; store.auc.SQN != want || len(pub.sqns) != 1 || pub.sqns[0] != want {
				t.Errorf("stored SQN %d, published %v, want %d", store.auc.SQN, pub.sqns, want)
			}
		})
	}
}
