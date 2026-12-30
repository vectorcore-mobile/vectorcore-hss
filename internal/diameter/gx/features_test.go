package gx

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

type ccriStore struct {
	ccrtStore
	upserts []models.ServingAPN
}

func (s *ccriStore) GetSubscriberByIMSI(context.Context, string) (*models.Subscriber, error) {
	return &models.Subscriber{SubscriberID: 7, IMSI: "246990200000011"}, nil
}
func (s *ccriStore) GetAPNByName(context.Context, string) (*models.APN, error) {
	return nil, repository.ErrNotFound
}
func (s *ccriStore) UpsertServingAPN(_ context.Context, r *models.ServingAPN) error {
	s.upserts = append(s.upserts, *r)
	return nil
}

type addrConn struct{ diam.Conn }

func (addrConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 3868} }

func features(id, list uint32) *diam.AVP {
	return diam.NewAVP(avp.SupportedFeatures, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(id)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(list)),
	}})
}

func runCCR(t *testing.T, reqType int, sf ...*diam.AVP) (*diam.Message, *ccriStore) {
	t.Helper()
	return runCCRPub(t, reqType, geored.NoopTypedPublisher{}, sf...)
}

func runCCRPub(t *testing.T, reqType int, pub geored.TypedPublisher, sf ...*diam.AVP) (*diam.Message, *ccriStore) {
	t.Helper()
	loadGxTestDicts(t)
	store := &ccriStore{}
	h := &Handlers{store: store, log: zap.NewNop(), pub: pub, timeout: time.Second}
	m := diam.NewRequest(diam.CreditControl, AppIDGx, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("smf;1;51;app_gx"))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("smf"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("epc"))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDGx))
	m.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(reqType))
	m.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(1)),
		diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String("246990200000011")),
	}})
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String("ims"))
	for _, a := range sf {
		m.AddAVP(a)
	}
	ans, err := h.CCR(addrConn{}, m)
	if err != nil {
		t.Fatalf("CCR: %v", err)
	}
	return ans, store
}

func ccaFeatures(ans *diam.Message) map[uint32]uint32 { return OfferedFeatures(ans) }

// TS 29.212 §5.4.1: the CCA lists only the features both sides support, and
// none when the CCR had none. Bit 24 (PCSCF-Restoration-Enhancement, table
// 5.4.1.1) is recorded on the Gx session.
func TestCCRInitialNegotiatesFeatures(t *testing.T) {
	ans, store := runCCR(t, CCRequestTypeInitial, features(1, FeatureRel8|FeatureRel9|1<<2|FeaturePCSCFRestorationEnhancement), features(2, 1))
	got := ccaFeatures(ans)
	if want := FeatureRel8 | FeatureRel9 | FeaturePCSCFRestorationEnhancement; got[1] != want {
		t.Fatalf("CCA Feature-List-ID 1 = %#x, want %#x", got[1], want)
	}
	if _, ok := got[2]; ok {
		t.Fatal("CCA lists Feature-List-ID 2, which this PCRF does not support")
	}
	for _, a := range ans.AVP {
		if a.Code == avp.SupportedFeatures && a.Flags&avp.Mbit != 0 {
			t.Fatal("CCA Supported-Features with the M bit")
		}
	}
	if r := store.upserts[0].PCEFRestoration; r == nil || !*r {
		t.Fatalf("PCEF restoration support not recorded: %v", r)
	}

	ans, store = runCCR(t, CCRequestTypeInitial)
	if got := ccaFeatures(ans); len(got) != 0 {
		t.Fatalf("CCA lists features %v for a CCR without Supported-Features", got)
	}
	if r := store.upserts[0].PCEFRestoration; r == nil || *r {
		t.Fatalf("PCEF restoration support = %v, want false", r)
	}
}

// Features are negotiated on the initial CCR only; a CCR-U keeps the stored
// value (nil) and its CCA carries no Supported-Features.
func TestCCRUpdateKeepsNegotiation(t *testing.T) {
	ans, store := runCCR(t, CCRequestTypeUpdate, features(1, FeatureRel8))
	if got := ccaFeatures(ans); len(got) != 0 {
		t.Fatalf("CCA-U lists features %v", got)
	}
	if store.upserts[0].PCEFRestoration != nil {
		t.Fatal("CCR-U overwrote the PCEF restoration support")
	}
}
