package gx

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/basedict"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

type ccrtStore struct {
	repository.Repository
	deleted []string
}

func (s *ccrtStore) GetServingAPNBySession(context.Context, string) (*models.ServingAPN, error) {
	return nil, repository.ErrNotFound
}
func (s *ccrtStore) DeleteServingAPNBySession(_ context.Context, sid string) error {
	s.deleted = append(s.deleted, sid)
	return nil
}
func (s *ccrtStore) DeleteEmergencySubscriberByIMSI(context.Context, string) error { return nil }

// TS 29.214 §4.4.6.1: the end of the IP-CAN session (CCR-T, TS 29.213
// IP-CAN session termination step 3) is reported so Rx can send its ASRs.
func TestCCRTerminationReportsSessionEnd(t *testing.T) {
	loadGxTestDicts(t)
	store := &ccrtStore{}
	h := &Handlers{store: store, log: zap.NewNop(), pub: geored.NoopTypedPublisher{}, timeout: time.Second}
	var ended []string
	h.OnSessionTerminated(func(sid string) { ended = append(ended, sid) })

	m := diam.NewRequest(diam.CreditControl, 16777238, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("smf;1;51;app_gx"))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("smf"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(16777238))
	m.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(CCRequestTypeTermination))
	m.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(2))
	if _, err := h.CCR(nil, m); err != nil {
		t.Fatalf("CCR-T: %v", err)
	}
	if len(ended) != 1 || ended[0] != "smf;1;51;app_gx" {
		t.Fatalf("session end reported %v", ended)
	}
}

var gxDictOnce sync.Once

func loadGxTestDicts(t *testing.T) {
	t.Helper()
	gxDictOnce.Do(func() {
		if err := basedict.Load(); err != nil {
			t.Fatal(err)
		}
		if err := LoadDict(); err != nil {
			t.Fatal(err)
		}
	})
}

type gxAddPublisher struct {
	geored.NoopTypedPublisher
	added []geored.PayloadGxSessionAdd
}

func (p *gxAddPublisher) PublishGxSessionAdd(a geored.PayloadGxSessionAdd) {
	p.added = append(p.added, a)
}

// The GeoRed event of a CCR-I has what the other nodes need to bind an Rx
// session and to reach the PCEF (TS 29.213 §5.2).
func TestCCRInitialPublishesBindingData(t *testing.T) {
	pub := &gxAddPublisher{}
	_, store := runCCRPub(t, CCRequestTypeInitial, pub)
	if len(pub.added) != 1 || len(store.upserts) != 1 {
		t.Fatalf("published %d, stored %d", len(pub.added), len(store.upserts))
	}
	p, r := pub.added[0], store.upserts[0]
	if p.PGWPeer == nil || *p.PGWPeer != "smf" || p.PGWRealm == nil || *p.PGWRealm != "epc" ||
		p.Timestamp == nil || !p.Timestamp.Equal(*r.ServingPGWTimestamp) {
		t.Fatalf("published %+v", p)
	}
}
