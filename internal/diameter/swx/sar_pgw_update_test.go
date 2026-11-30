package swx

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const pgwTestIMSI = "311435300070599"

// pgwStore records PGW identity writes on top of swxSARStore.
type pgwStore struct {
	swxSARStore
	upserts []models.PGWIdentity
	deletes int
}

func (s *pgwStore) UpsertPGWIdentity(_ context.Context, rec *models.PGWIdentity) error {
	s.upserts = append(s.upserts, *rec)
	return nil
}

// GetPGWIdentity returns the last upsert for the APN, like the real store.
func (s *pgwStore) GetPGWIdentity(_ context.Context, subscriberID int, apn string) (*models.PGWIdentity, error) {
	for i := len(s.upserts) - 1; i >= 0; i-- {
		r := s.upserts[i]
		if r.SubscriberID == subscriberID && models.PGWIdentityAPNKey(r.APN) == models.PGWIdentityAPNKey(apn) {
			return &r, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (s *pgwStore) DeletePGWIdentity(_ context.Context, _ int, _ string) error {
	s.deletes++
	return nil
}

func newPGWStore() *pgwStore {
	enabled := true
	return &pgwStore{swxSARStore: swxSARStore{
		// Registered at MAR by the AAA that newSARRequest comes from.
		sub: &models.Subscriber{SubscriberID: 42, IMSI: pgwTestIMSI, Enabled: &enabled, DefaultAPN: 1, APNList: "1",
			ServingAAA: strPtr(testAAA), ServingAAARealm: strPtr("example.net")},
		apns: map[int]*models.APN{1: {APNID: 1, APN: "ims", APNAMBRDown: 1000, APNAMBRUp: 1000, QCI: 5, ARPPriority: 1}},
	}}
}

func newPGWTestHandlers(store repository.Repository) *Handlers {
	return NewHandlers(&config.Config{
		HSS: config.HSSConfig{OriginHost: "hss.example.net", OriginRealm: "example.net"},
	}, store, zap.NewNop(), nil)
}

// sarWithType builds a SAR of the given type; extra AVPs are appended.
func sarWithType(imsi string, sat int, extra ...*diam.AVP) *diam.Message {
	msg := newSARRequest(imsi)
	for _, a := range msg.AVP {
		if a.Code == avpServerAssignmentType {
			a.Data = datatype.Enumerated(sat)
		}
	}
	for _, a := range extra {
		msg.AddAVP(a)
	}
	return msg
}

func mip6AgentInfoAVP(host, realm string, addrs ...net.IP) *diam.AVP {
	var children []*diam.AVP
	for _, ip := range addrs {
		children = append(children, diam.NewAVP(334, avp.Mbit, 0, datatype.Address(ip)))
	}
	if host != "" {
		children = append(children, diam.NewAVP(348, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm)),
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(host)),
		}}))
	}
	return diam.NewAVP(486, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

// overTheWire serializes msg and decodes it again with the loaded
// dictionaries, as the server does for a request read from a peer.
func overTheWire(t *testing.T, msg *diam.Message) *diam.Message {
	t.Helper()
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	out, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestSARPGWUpdateStoresPGWIdentity(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	h := newPGWTestHandlers(store)

	req := overTheWire(t, sarWithType(pgwTestIMSI, sarPGWUpdate,
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
		diam.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(3)),
		mip6AgentInfoAVP("pgw1.epc.mnc435.mcc311.3gppnetwork.org", "epc.mnc435.mcc311.3gppnetwork.org",
			net.ParseIP("10.90.250.10"), net.ParseIP("2001:db8::10")),
	))

	ans, err := h.SAR(nil, req)
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	requireSuccess(t, ans)
	if findAVPDirect(ans, avpNon3GPPUserData, Vendor3GPP) != nil {
		t.Fatal("PGW_UPDATE answer must not carry Non-3GPP-User-Data")
	}

	if len(store.upserts) != 1 {
		t.Fatalf("upserts = %d, want 1", len(store.upserts))
	}
	got := store.upserts[0]
	if got.SubscriberID != 42 || got.APN != "ims" || got.Source != models.PGWIdentitySourceSWxPGWUpdate {
		t.Fatalf("record = %+v", got)
	}
	if got.MIPHomeAgentHost == nil || *got.MIPHomeAgentHost != "pgw1.epc.mnc435.mcc311.3gppnetwork.org" ||
		got.MIPHomeAgentRealm == nil || *got.MIPHomeAgentRealm != "epc.mnc435.mcc311.3gppnetwork.org" {
		t.Fatalf("host/realm = %v/%v", got.MIPHomeAgentHost, got.MIPHomeAgentRealm)
	}
	if got.MIPHomeAgentIPv4 == nil || *got.MIPHomeAgentIPv4 != "10.90.250.10" ||
		got.MIPHomeAgentIPv6 == nil || *got.MIPHomeAgentIPv6 != "2001:db8::10" {
		t.Fatalf("addresses = %v/%v", got.MIPHomeAgentIPv4, got.MIPHomeAgentIPv6)
	}
	if got.ContextIdentifier == nil || *got.ContextIdentifier != 3 {
		t.Fatalf("context id = %v", got.ContextIdentifier)
	}
}

func TestSARPGWUpdateAddressOnly(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	h := newPGWTestHandlers(store)

	req := overTheWire(t, sarWithType(pgwTestIMSI, sarPGWUpdate,
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
		mip6AgentInfoAVP("", "", net.ParseIP("10.90.250.10")),
	))
	ans, err := h.SAR(nil, req)
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	requireSuccess(t, ans)
	if len(store.upserts) != 1 || store.upserts[0].MIPHomeAgentHost != nil ||
		*store.upserts[0].MIPHomeAgentIPv4 != "10.90.250.10" {
		t.Fatalf("upserts = %+v", store.upserts)
	}
}

func TestSARPGWUpdateWithoutAgentInfoStoresNothing(t *testing.T) {
	loadTestDict(t)
	for name, extra := range map[string][]*diam.AVP{
		"no MIP6-Agent-Info":    {diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims"))},
		"empty MIP6-Agent-Info": {diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")), mip6AgentInfoAVP("", "")},
	} {
		t.Run(name, func(t *testing.T) {
			store := newPGWStore()
			ans, err := newPGWTestHandlers(store).SAR(nil, overTheWire(t, sarWithType(pgwTestIMSI, sarPGWUpdate, extra...)))
			if err != nil {
				t.Fatalf("SAR: %v", err)
			}
			requireSuccess(t, ans)
			if len(store.upserts) != 0 {
				t.Fatalf("stored %+v, want nothing", store.upserts)
			}
		})
	}
}

func TestSARPGWUpdateUnknownIMSI(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	_, err := newPGWTestHandlers(store).SAR(nil, sarWithType("001019999999999", sarPGWUpdate,
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
		mip6AgentInfoAVP("pgw1", "epc"),
	))
	if err != repository.ErrNotFound {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if len(store.upserts) != 0 {
		t.Fatal("stored identity for unknown IMSI")
	}
}

func TestSARDeregistrationKeepsPGWIdentity(t *testing.T) {
	loadTestDict(t)
	for _, sat := range []int{sarUserDeregistration, sarAdministrativeDeregistration} {
		store := newPGWStore()
		ans, err := newPGWTestHandlers(store).SAR(nil, sarWithType(pgwTestIMSI, sat))
		if err != nil {
			t.Fatalf("SAR %d: %v", sat, err)
		}
		requireSuccess(t, ans)
		if store.deletes != 0 || len(store.upserts) != 0 {
			t.Fatalf("SAR %d touched PGW identities (deletes=%d upserts=%d)", sat, store.deletes, len(store.upserts))
		}
	}
}

func TestSARAAAUserDataRequestReturnsUserData(t *testing.T) {
	loadTestDict(t)
	ans, err := newPGWTestHandlers(newPGWStore()).SAR(nil, sarWithType(pgwTestIMSI, sarAAAUserDataRequest))
	if err != nil {
		t.Fatalf("SAR: %v", err)
	}
	if findAVPDirect(ans, avpNon3GPPUserData, Vendor3GPP) == nil {
		t.Fatal("AAA_USER_DATA_REQUEST answer missing Non-3GPP-User-Data")
	}
}

func TestSARPGWUpdateTriggersIDROnlyOnChange(t *testing.T) {
	loadTestDict(t)
	store := newPGWStore()
	calls := make(chan string, 10)
	h := newPGWTestHandlers(store).WithOnPGWIdentityChanged(func(imsi string) { calls <- imsi })

	update := func(host string) {
		t.Helper()
		ans, err := h.SAR(nil, sarWithType(pgwTestIMSI, sarPGWUpdate,
			diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")),
			mip6AgentInfoAVP(host, "epc.example.org"),
		))
		if err != nil {
			t.Fatalf("SAR: %v", err)
		}
		requireSuccess(t, ans)
	}
	expectCall := func(want bool) {
		t.Helper()
		select {
		case imsi := <-calls:
			if !want {
				t.Fatalf("unexpected IDR trigger for %s", imsi)
			}
			if imsi != pgwTestIMSI {
				t.Fatalf("IDR trigger IMSI = %s", imsi)
			}
		case <-time.After(200 * time.Millisecond):
			if want {
				t.Fatal("no IDR trigger")
			}
		}
	}

	update("pgw1.epc.example.org") // first identity
	expectCall(true)
	update("PGW1.epc.example.org") // same PGW again (case differs only)
	expectCall(false)
	update("pgw2.epc.example.org") // PGW changed
	expectCall(true)
}

func TestSARPGWUpdateWithoutAgentInfoDoesNotTriggerIDR(t *testing.T) {
	loadTestDict(t)
	calls := make(chan string, 1)
	h := newPGWTestHandlers(newPGWStore()).WithOnPGWIdentityChanged(func(imsi string) { calls <- imsi })
	if _, err := h.SAR(nil, sarWithType(pgwTestIMSI, sarPGWUpdate,
		diam.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String("ims")))); err != nil {
		t.Fatalf("SAR: %v", err)
	}
	select {
	case <-calls:
		t.Fatal("IDR triggered without a stored identity")
	case <-time.After(200 * time.Millisecond):
	}
}

// TS 29.273 §8.1.2.2.2.2 PGW_UPDATE: the APN must be identified (Service-
// Selection or Context-Identifier) and subscribed, or covered by the wildcard
// APN; otherwise DIAMETER_UNABLE_TO_COMPLY as a Result-Code.
func TestSARPGWUpdateAPNValidation(t *testing.T) {
	loadTestDict(t)
	agent := func() *diam.AVP { return mip6AgentInfoAVP("pgw1.epc.example.org", "epc.example.org") }
	cid := func(v uint32) *diam.AVP {
		return diam.NewAVP(avp.ContextIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(v))
	}

	for _, tc := range []struct {
		name     string
		apns     map[int]*models.APN
		apnList  string
		avps     []*diam.AVP
		want     uint32
		storedAs string // "" = nothing stored
	}{
		{name: "subscribed, full APN form", avps: []*diam.AVP{serviceSelectionAVP("IMS.mnc435.mcc311.gprs"), agent()},
			want: diam.Success, storedAs: "ims"},
		{name: "not subscribed", avps: []*diam.AVP{serviceSelectionAVP("internet"), agent()},
			want: diam.UnableToComply},
		{name: "wildcard subscribed", apnList: "1,2",
			apns: map[int]*models.APN{1: {APNID: 1, APN: "ims"}, 2: {APNID: 2, APN: "*"}},
			avps: []*diam.AVP{serviceSelectionAVP("corp.example"), agent()}, want: diam.Success, storedAs: "corp.example"},
		{name: "context identifier only", apnList: "1,2",
			apns: map[int]*models.APN{1: {APNID: 1, APN: "internet"}, 2: {APNID: 2, APN: "ims"}},
			avps: []*diam.AVP{cid(2), agent()}, want: diam.Success, storedAs: "ims"},
		{name: "unknown context identifier", avps: []*diam.AVP{cid(9), agent()}, want: diam.UnableToComply},
		{name: "no APN in request", avps: []*diam.AVP{agent()}, want: diam.UnableToComply},
		{name: "not subscribed, no MIP6-Agent-Info", avps: []*diam.AVP{serviceSelectionAVP("internet")},
			want: diam.UnableToComply},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newPGWStore()
			if tc.apns != nil {
				store.apns = tc.apns
			}
			if tc.apnList != "" {
				store.sub.APNList = tc.apnList
			}
			code, ans := sarResult(t, newPGWTestHandlers(store), sarWithType(pgwTestIMSI, sarPGWUpdate, tc.avps...))
			if code != tc.want {
				t.Fatalf("result = %d, want %d", code, tc.want)
			}
			if tc.want == diam.UnableToComply && findAVPDirect(ans, avp.ResultCode, 0) == nil {
				t.Fatal("UNABLE_TO_COMPLY must be a Result-Code")
			}
			switch {
			case tc.storedAs == "" && len(store.upserts) != 0:
				t.Fatalf("stored %+v, want nothing", store.upserts)
			case tc.storedAs != "" && (len(store.upserts) != 1 || models.PGWIdentityAPNKey(store.upserts[0].APN) != tc.storedAs):
				t.Fatalf("stored %+v, want one for %q", store.upserts, tc.storedAs)
			}
		})
	}
}
