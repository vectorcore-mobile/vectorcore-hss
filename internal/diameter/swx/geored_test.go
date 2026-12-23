package swx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
)

// recPub records the GeoRed events relevant to SWx.
type recPub struct {
	geored.NoopTypedPublisher
	aaa []geored.PayloadServingAAA
	put []geored.PayloadPGWIdentity
}

func (r *recPub) PublishServingAAA(p geored.PayloadServingAAA)      { r.aaa = append(r.aaa, p) }
func (r *recPub) PublishPGWIdentityPut(p geored.PayloadPGWIdentity) { r.put = append(r.put, p) }

func TestSARPublishesGeoredOnChangeOnly(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	pub := &recPub{}
	h := newPGWTestHandlers(store).WithGeored(pub)

	update := func(host string) {
		t.Helper()
		runSAR(t, h, sarWithType(pgwTestIMSI, sarPGWUpdate, serviceSelectionAVP("ims"), mip6AgentInfoAVP(host, "epc.example.org")))
	}
	update("pgw1.epc.example.org")
	update("pgw1.epc.example.org") // unchanged: no events
	update("pgw2.epc.example.org")

	if len(pub.put) != 2 || pub.put[0].IMSI != pgwTestIMSI || pub.put[0].APN != "ims" ||
		*pub.put[1].MIPHomeAgentHost != "pgw2.epc.example.org" || pub.put[1].Source != "swx_pgw_update" {
		t.Fatalf("pgw_identity_put events = %+v", pub.put)
	}
	if len(pub.aaa) != 0 {
		t.Fatalf("SAR PGW_UPDATE must not publish serving_aaa: %+v", pub.aaa)
	}

	// Deregistration from the AAA on record publishes a clear.
	store.sub.ServingAAA = strPtr(testAAA)
	runSAR(t, h, sarWithType(pgwTestIMSI, sarUserDeregistration))
	if len(pub.aaa) != 1 || pub.aaa[0].ServingAAA != nil || pub.aaa[0].Timestamp == nil {
		t.Fatalf("deregistration should publish a clear: %+v", pub.aaa)
	}
}

func TestMARPublishesServingAAA(t *testing.T) {
	h, _ := newMARHandlerWithStore(t, nil)
	pub := &recPub{}
	h.WithGeored(pub)
	ans, err := h.MAR(nil, marFrom(testAAA, false))
	if err != nil {
		t.Fatalf("MAR: %v", err)
	}
	requireSuccess(t, ans)
	if len(pub.aaa) != 1 || pub.aaa[0].ServingAAA == nil || *pub.aaa[0].ServingAAA != testAAA || pub.aaa[0].IMSI != testSWxIMSI {
		t.Fatalf("serving_aaa events = %+v", pub.aaa)
	}
}

func serviceSelectionAVP(apn string) *diam.AVP {
	return diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(apn))
}
