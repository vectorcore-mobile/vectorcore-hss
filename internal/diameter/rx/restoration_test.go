package rx

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const pgwHost = "smf.epc.mnc099.mcc246.3gppnetwork.org"

func (s *bindingStore) GetServingAPNByIMSIAndAPN(ctx context.Context, imsi, apn string) (*models.ServingAPN, error) {
	sub, err := s.GetSubscriberByIMSI(ctx, imsi)
	if err != nil {
		return nil, err
	}
	for i := range s.serving {
		if s.serving[i].SubscriberID == sub.SubscriberID && s.serving[i].APNName == apn {
			return &s.serving[i], nil
		}
	}
	return nil, repository.ErrNotFound
}

func (s aarStore) GetServingAPNByIMSIAndAPN(ctx context.Context, imsi, apn string) (*models.ServingAPN, error) {
	return s.b.GetServingAPNByIMSIAndAPN(ctx, imsi, apn)
}

// pgwConn records the Gx RARs written to the PGW.
type pgwConn struct {
	diam.Conn
	mu   sync.Mutex
	sent []*diam.Message
}

func (c *pgwConn) Write(b []byte) (int, error) {
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.sent = append(c.sent, m)
	c.mu.Unlock()
	return len(b), nil
}

type pgwPeers struct{ pgw *pgwConn }

func (p pgwPeers) GetConn(host string) (diam.Conn, bool) {
	if host == pgwHost {
		return p.pgw, true
	}
	return nil, false
}

func boolp(b bool) *bool { return &b }

// newRestorationTest: subscriber 7 has an internet and an IMS Gx session;
// pcef sets what the PCEF of the IMS session offered.
func newRestorationTest(t *testing.T, pcef *bool) (*Handlers, *pgwConn) {
	t.Helper()
	buildAAR(t, "dict-load")
	b := newCaptureBindingStore()
	for i := range b.serving {
		b.serving[i].PCEFRestoration = pcef
	}
	pgw := &pgwConn{}
	h := &Handlers{
		store: aarStore{b: b}, log: zap.NewNop(), peers: pgwPeers{pgw},
		originHost: "pcrf.epc", originRealm: "epc",
		sessions: map[string]*rxSession{}, pending: map[txKey]chan *diam.Message{},
		async: func(f func()) { f() }, afterFunc: func(time.Duration, func()) {},
	}
	return h, pgw
}

// restorationAAR is what our P-CSCF sends (TS 29.214 §4.4.7, no UE IP):
// Rx-Request-Type PCSCF_RESTORATION, Auth-Session-State NO_STATE_MAINTAINED,
// IMSI, APN, and Supported-Features list 2 bit 0 when withFeature.
func restorationAAR(t *testing.T, withFeature bool, framedIP net.IP) *diam.Message {
	t.Helper()
	m := diam.NewRequest(diam.AA, AppIDRx, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pcscf;9;restore"))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcscf.ims"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("ims"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avpRxRequestType, avp.Vbit, Vendor3GPP, datatype.Enumerated(RxRequestTypePCSCFRestoration))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(SubscriptionIDTypeIMSI)),
		diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String("246990200000011")),
	}})
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String("ims"))
	if framedIP != nil {
		m.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.OctetString(framedIP.To4()))
	}
	if withFeature {
		m.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
			diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(2)),
			diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		}})
	}
	b, err := m.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	out, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func featureList(ans *diam.Message, id uint32) (uint32, bool) {
	for _, a := range ans.AVP {
		if a.Code != avp.SupportedFeatures {
			continue
		}
		var gotID, list uint32
		for _, c := range a.Data.(*diam.GroupedAVP).AVP {
			switch c.Code {
			case avp.FeatureListID:
				gotID = uint32(c.Data.(datatype.Unsigned32))
			case avp.FeatureList:
				list = uint32(c.Data.(datatype.Unsigned32))
			}
		}
		if gotID == id {
			return list, true
		}
	}
	return 0, false
}

func requireNoState(t *testing.T, h *Handlers, ans *diam.Message) {
	t.Helper()
	a, err := ans.FindAVP(avp.AuthSessionState, 0)
	if err != nil || int(a.Data.(datatype.Enumerated)) != 1 {
		t.Fatal("AAA without Auth-Session-State NO_STATE_MAINTAINED (TS 29.214 §4.4.7)")
	}
	if len(h.sessions) != 0 {
		t.Fatal("Rx session kept for a restoration request")
	}
}

// TS 29.214 §4.4.7, TS 29.212 §4.5.18a, TS 23.380 §5.5.2 steps 5-7.
func TestRestorationSendsGxRAR(t *testing.T) {
	for name, ip := range map[string]net.IP{"IMSI and APN": nil, "UE IP": net.ParseIP("10.46.0.26")} {
		t.Run(name, func(t *testing.T) {
			h, pgw := newRestorationTest(t, boolp(true))
			ans, err := h.AAR(nil, restorationAAR(t, true, ip))
			if err != nil {
				t.Fatalf("AAR: %v", err)
			}
			if rc, erc := answerCodes(t, ans); rc != diam.Success || erc != 0 {
				t.Fatalf("Result-Code %d Experimental %d, want success", rc, erc)
			}
			requireNoState(t, h, ans)
			if l, ok := featureList(ans, 2); !ok || l != 1 {
				t.Fatalf("AAA Feature-List-ID 2 = %d (present %v), want bit 0 (§5.4.1)", l, ok)
			}
			if _, ok := featureList(ans, 1); ok {
				t.Fatal("AAA lists Feature-List-ID 1, which the AAR did not offer")
			}
			if len(pgw.sent) != 1 {
				t.Fatalf("%d Gx RARs, want 1", len(pgw.sent))
			}
			rar := pgw.sent[0]
			if rar.Header.CommandCode != cmdRAR || rar.Header.ApplicationID != appIDGx {
				t.Fatalf("not a Gx RAR: %v", rar.Header)
			}
			sid, _ := rar.FindAVP(avp.SessionID, 0)
			if string(sid.Data.(datatype.UTF8String)) != "smf;1790704676;51;app_gx" {
				t.Fatalf("RAR on Gx session %v, want the IMS session", sid.Data)
			}
			ind, err := rar.FindAVP(avpPCSCFRestorationIndication, Vendor3GPP)
			if err != nil || ind == nil || uint32(ind.Data.(datatype.Unsigned32)) != pcscfRestoration {
				t.Fatalf("PCSCF-Restoration-Indication = %v, want 0", ind)
			}
			if ind.Flags&avp.Mbit != 0 {
				t.Fatal("PCSCF-Restoration-Indication has the M bit (TS 29.212 §5.4.1)")
			}
		})
	}
}

// Operator decision: either side without PCSCF-Restoration-Enhancement →
// REQUESTED_SERVICE_NOT_AUTHORIZED (5063, TS 29.214 §5.5), no RAR.
func TestRestorationWithoutFeature(t *testing.T) {
	cases := map[string]struct {
		pcef    *bool
		offered bool
	}{
		"P-CSCF did not offer":   {boolp(true), false},
		"PCEF did not offer":     {boolp(false), true},
		"PCEF support not known": {nil, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h, pgw := newRestorationTest(t, c.pcef)
			ans, err := h.AAR(nil, restorationAAR(t, c.offered, nil))
			if err != nil {
				t.Fatalf("AAR: %v", err)
			}
			if rc, erc := answerCodes(t, ans); rc != 0 || erc != DiameterRequestedServiceNotAuthorized {
				t.Fatalf("Result-Code %d Experimental %d, want Experimental 5063", rc, erc)
			}
			requireNoState(t, h, ans)
			if len(pgw.sent) != 0 {
				t.Fatal("Gx RAR sent")
			}
		})
	}
}

// TS 29.213 §5.2 + TS 29.214 §4.4.1: no IMS PDN connection → 5065.
func TestRestorationNoSession(t *testing.T) {
	h, pgw := newRestorationTest(t, boolp(true))
	h.store.(aarStore).b.serving = h.store.(aarStore).b.serving[:1] // internet PDN only
	ans, err := h.AAR(nil, restorationAAR(t, true, nil))
	if err != nil {
		t.Fatalf("AAR: %v", err)
	}
	if rc, erc := answerCodes(t, ans); rc != 0 || erc != DiameterIPCANSessionNotAvailable {
		t.Fatalf("Result-Code %d Experimental %d, want Experimental 5065", rc, erc)
	}
	requireNoState(t, h, ans)
	if len(pgw.sent) != 0 {
		t.Fatal("Gx RAR sent")
	}
}
