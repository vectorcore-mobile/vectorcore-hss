package sh

import (
	"context"
	"encoding/xml"
	"errors"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

const (
	testSI          = "MMTEL-Services" // TS 29.364 §7.2.0
	testServiceData = `<MMTelServices><complete-communication-diversion/></MMTelServices>`
	testSubID       = 7
)

// repoStore is shStore plus Sh repository data (RepositoryDataStore).
type repoStore struct {
	*shStore
	rows    map[string]*models.ShRepositoryData // by Service-Indication
	err     error
	busy    bool
	lookups []string
	// subs are the Sh subscriptions (models.ShSubscription), subErr fails
	// their calls.
	subs   []models.ShSubscription
	nextID int
	subErr error
}

// UpsertShSubscriptions stores all or, with subErr, none.
func (s *repoStore) UpsertShSubscriptions(ctx context.Context, subs []*models.ShSubscription) error {
	if s.subErr != nil {
		return s.subErr
	}
	for _, sub := range subs {
		s.upsertShSubscription(sub)
	}
	return nil
}

func (s *repoStore) upsertShSubscription(sub *models.ShSubscription) {
	host := normalizeRealm(sub.OriginHost)
	for i, o := range s.subs {
		if o.IMSSubscriberID == sub.IMSSubscriberID && o.DataReference == sub.DataReference &&
			o.ServiceIndication == sub.ServiceIndication && o.OriginHost == host && o.UserIdentity == sub.UserIdentity {
			o.OriginRealm, o.UserName, o.ExpiryTime = sub.OriginRealm, sub.UserName, sub.ExpiryTime
			s.subs[i] = o
			return
		}
	}
	s.nextID++
	n := *sub
	n.ShSubscriptionID, n.OriginHost = s.nextID, host
	s.subs = append(s.subs, n)
}

func (s *repoStore) keep(drop func(models.ShSubscription) bool) int64 {
	var out []models.ShSubscription
	var n int64
	for _, o := range s.subs {
		if drop(o) {
			n++
			continue
		}
		out = append(out, o)
	}
	s.subs = out
	return n
}

func (s *repoStore) DeleteShSubscriptions(_ context.Context, id, ref int, sis []string, host, identity string) error {
	if s.subErr != nil {
		return s.subErr
	}
	host = normalizeRealm(host)
	in := map[string]bool{}
	for _, si := range sis {
		in[si] = true
	}
	s.keep(func(o models.ShSubscription) bool {
		return o.IMSSubscriberID == id && o.DataReference == ref && in[o.ServiceIndication] && o.OriginHost == host &&
			o.UserIdentity == identity
	})
	return nil
}

func (s *repoStore) ListShSubscriptions(_ context.Context, id, ref int, si string) ([]models.ShSubscription, error) {
	if s.subErr != nil {
		return nil, s.subErr
	}
	var out []models.ShSubscription
	for _, o := range s.subs {
		if o.IMSSubscriberID == id && o.DataReference == ref && o.ServiceIndication == si {
			out = append(out, o)
		}
	}
	return out, nil
}

func (s *repoStore) ListShSubscriptionsOfSubscriber(_ context.Context, id int) ([]models.ShSubscription, error) {
	if s.subErr != nil {
		return nil, s.subErr
	}
	var out []models.ShSubscription
	for _, o := range s.subs {
		if o.IMSSubscriberID == id {
			out = append(out, o)
		}
	}
	return out, nil
}

func (s *repoStore) DeleteShSubscriptionsForData(_ context.Context, id, ref int, si string) error {
	s.keep(func(o models.ShSubscription) bool {
		return o.IMSSubscriberID == id && o.DataReference == ref && o.ServiceIndication == si
	})
	return nil
}

func (s *repoStore) DeleteShSubscriptionsOfAS(_ context.Context, host, identity string) (int64, error) {
	host = normalizeRealm(host)
	return s.keep(func(o models.ShSubscription) bool { return o.OriginHost == host && o.UserIdentity == identity }), nil
}

func (s *repoStore) DeleteShSubscriptionsByID(_ context.Context, ids []int) error {
	s.keep(func(o models.ShSubscription) bool {
		for _, id := range ids {
			if o.ShSubscriptionID == id {
				return true
			}
		}
		return false
	})
	return nil
}

func (s *repoStore) ListAllShSubscriptions(context.Context) ([]models.ShSubscription, error) {
	return append([]models.ShSubscription(nil), s.subs...), nil
}

func (s *repoStore) GetShRepositoryData(_ context.Context, id int, si string) (*models.ShRepositoryData, error) {
	s.lookups = append(s.lookups, si)
	if s.err != nil {
		return nil, s.err
	}
	if r, ok := s.rows[si]; ok && r.IMSSubscriberID == id {
		return r, nil
	}
	return nil, repository.ErrNotFound
}

// UpdateShRepositoryData applies decide to the in-memory rows; busy makes it
// answer repository.ErrUpdateInProgress (TS 29.328 §6.1.2.1 step 5).
func (s *repoStore) UpdateShRepositoryData(_ context.Context, id int, si string,
	decide func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error)) error {
	if s.busy {
		return repository.ErrUpdateInProgress
	}
	if s.err != nil {
		return s.err
	}
	var cur *models.ShRepositoryData
	if r, ok := s.rows[si]; ok && r.IMSSubscriberID == id {
		c := *r
		cur = &c
	}
	d, err := decide(cur)
	if err != nil {
		return err
	}
	switch {
	case d.Remove:
		delete(s.rows, si)
	case d.Store != nil:
		s.rows[si] = &models.ShRepositoryData{IMSSubscriberID: id, ServiceIndication: si,
			SequenceNumber: d.Store.SequenceNumber, ServiceData: d.Store.ServiceData, LastModified: d.Store.LastModified}
	}
	return nil
}

// newRepoStore: the identityStore subscriber (ID testSubID) with
// MMTEL-Services data at sequence number 3, and a legacy sh_profile blob that
// must no longer be served.
func newRepoStore() *repoStore {
	reg := models.IMSRegStateRegistered
	base := identityStore(&reg, true)
	sub := base.byMSISDN[testMSISDN]
	sub.IMSSubscriberID = testSubID
	sub.ShProfile = ptr("<legacy/>")
	return &repoStore{shStore: base, rows: map[string]*models.ShRepositoryData{
		testSI: {IMSSubscriberID: testSubID, ServiceIndication: testSI, SequenceNumber: 3, ServiceData: testServiceData},
	}}
}

func handlersWithRealms(store repository.Repository, realms ...string) *Handlers {
	cfg := &config.Config{}
	cfg.HSS.OriginHost = "hss.test.net"
	cfg.HSS.OriginRealm = "test.net"
	cfg.HSS.MCC = "001"
	cfg.HSS.MNC = "01"
	cfg.HSS.ShAuthorizedRealms = realms
	return NewHandlers(cfg, store, zap.NewNop(), &noopPeerLookup{})
}

func withServiceIndications(req *diam.Message, sis ...string) *diam.Message {
	for _, si := range sis {
		req.NewAVP(avpServiceIndication, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(si))
	}
	return req
}

func setOriginRealm(req *diam.Message, realm string) *diam.Message {
	// A new message, so the AVP and message lengths are right.
	out := diam.NewRequest(req.Header.CommandCode, req.Header.ApplicationID, dict.Default)
	for _, a := range req.AVP {
		if a.Code == avp.OriginRealm {
			out.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(realm))
			continue
		}
		out.AddAVP(a)
	}
	return out
}

func withSupportedFeatures(req *diam.Message, mandatory bool, list uint32) *diam.Message {
	flags := uint8(avp.Vbit)
	if mandatory {
		flags |= avp.Mbit
	}
	req.NewAVP(avp.SupportedFeatures, flags, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, Vendor3GPP, datatype.Unsigned32(1)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, Vendor3GPP, datatype.Unsigned32(list)),
	}})
	return req
}

func repoUDR(sis ...string) *diam.Message {
	return withServiceIndications(buildUDRByPublicIdentity(testTelPlus, DataReferenceRepositoryData), sis...)
}

func udr(t *testing.T, h *Handlers, req *diam.Message) *diam.Message {
	t.Helper()
	ans, err := h.UDR(nil, wire(t, req))
	if err != nil {
		t.Fatal(err)
	}
	return ans
}

func failedAVPs(t *testing.T, ans *diam.Message) []*diam.AVP {
	t.Helper()
	f := findAVPDirect(ans, avp.FailedAVP, 0)
	if f == nil {
		t.Fatal("missing Failed-AVP")
	}
	return f.Data.(*diam.GroupedAVP).AVP
}

type shDataDoc struct {
	XMLName        xml.Name `xml:"Sh-Data"`
	RepositoryData []struct {
		ServiceIndication string `xml:"ServiceIndication"`
		SequenceNumber    int    `xml:"SequenceNumber"`
		ServiceData       *struct {
			Inner string `xml:",innerxml"`
		} `xml:"ServiceData"`
	} `xml:"RepositoryData"`
}

// TS 29.328 §6.1.1.1 step 5: the stored data in a RepositoryData element per
// ShDataType_Rel17.xsd (Sh-Data / RepositoryData: ServiceIndication,
// SequenceNumber, ServiceData), DIAMETER_SUCCESS. Every public identity of the
// subscriber reaches it (table 7.6.1 Note 3), and the sh_profile blob is not
// answered.
func TestUDR_RepositoryDataStored(t *testing.T) {
	for _, identity := range allNonBarred {
		store := newRepoStore()
		h := newShTestHandlers(store)
		req := withServiceIndications(buildUDRByPublicIdentity(identity, DataReferenceRepositoryData), testSI)
		ans := udr(t, h, req)
		requireResultCode(t, ans, diam.Success)
		ud := findAVPDirect(ans, avpUserData, Vendor3GPP)
		if ud == nil {
			t.Fatalf("%s: missing User-Data", identity)
		}
		var doc shDataDoc
		if err := xml.Unmarshal([]byte(ud.Data.(datatype.OctetString)), &doc); err != nil {
			t.Fatalf("%s: User-Data is not Sh-Data XML: %v", identity, err)
		}
		if len(doc.RepositoryData) != 1 {
			t.Fatalf("%s: %d RepositoryData, want 1", identity, len(doc.RepositoryData))
		}
		rd := doc.RepositoryData[0]
		if rd.ServiceIndication != testSI || rd.SequenceNumber != 3 || rd.ServiceData == nil || rd.ServiceData.Inner != testServiceData {
			t.Fatalf("%s: RepositoryData = %+v", identity, rd)
		}
	}
}

// TS 29.328 §6.1.1.1 step 5, without Notif-Eff: data not available →
// DIAMETER_SUCCESS without User-Data.
func TestUDR_RepositoryDataNotStored(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	ans := udr(t, h, repoUDR("OTHER-SERVICE"))
	requireResultCode(t, ans, diam.Success)
	if findAVPDirect(ans, avpUserData, Vendor3GPP) != nil {
		t.Fatal("User-Data present for data that is not stored")
	}
	if len(store.lookups) != 1 || store.lookups[0] != "OTHER-SERVICE" {
		t.Fatalf("lookups = %v", store.lookups)
	}
}

// A database error reading the data: DIAMETER_UNABLE_TO_COMPLY (§6.1.1.1).
func TestUDR_RepositoryDataReadErrorUnableToComply(t *testing.T) {
	store := newRepoStore()
	store.err = errors.New("db down")
	h := newShTestHandlers(store)
	ans, _ := h.UDR(nil, wire(t, repoUDR(testSI)))
	requireResultCode(t, ans, diam.UnableToComply)
}

// Data-Reference 0 without Service-Indication (TS 29.328 §6.1.1.1 "shall be
// present"): DIAMETER_MISSING_AVP with an empty Service-Indication in
// Failed-AVP (RFC 6733 §7.1.5; Q75). Neither the sh_profile blob nor a built
// profile is answered.
func TestUDR_RepositoryDataWithoutServiceIndicationMissingAVP(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	ans := udr(t, h, repoUDR())
	requireResultCode(t, ans, diam.MissingAVP)
	if findAVPDirect(ans, avpUserData, Vendor3GPP) != nil {
		t.Fatal("User-Data present")
	}
	inner := failedAVPs(t, ans)
	if len(inner) != 1 || inner[0].Code != avpServiceIndication || inner[0].VendorID != Vendor3GPP {
		t.Fatalf("Failed-AVP = %v, want Service-Indication (vendor 10415)", inner)
	}
	if v := inner[0].Data.(datatype.OctetString); len(v) != 0 {
		t.Fatalf("Failed-AVP Service-Indication = %q, want empty", v)
	}
	if len(store.lookups) != 0 {
		t.Fatal("repository data read without a Service-Indication")
	}
}

// Several Service-Indications or Data-References without Notif-Eff (Q79):
// DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with the second one in Failed-AVP.
func TestUDR_SeveralServiceIndicationsOccursTooManyTimes(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	ans := udr(t, h, repoUDR(testSI, "OTHER-SERVICE"))
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	inner := failedAVPs(t, ans)
	if len(inner) != 1 || inner[0].Code != avpServiceIndication || string(inner[0].Data.(datatype.OctetString)) != "OTHER-SERVICE" {
		t.Fatalf("Failed-AVP = %v, want the second Service-Indication", inner)
	}
}

func TestUDR_SeveralDataReferencesOccursTooManyTimes(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildUDRByPublicIdentity(testTelPlus, DataReferenceIMSUserState)
	req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(DataReferenceSCSCFName))
	ans := udr(t, h, req)
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	inner := failedAVPs(t, ans)
	if len(inner) != 1 || inner[0].Code != avpDataReference || int32(inner[0].Data.(datatype.Enumerated)) != DataReferenceSCSCFName {
		t.Fatalf("Failed-AVP = %v, want the second Data-Reference", inner)
	}
}

// TS 29.328 §6.1.1.1 step 3, table 7.6.1: an MSISDN is not an access key of
// RepositoryData: DIAMETER_ERROR_OPERATION_NOT_ALLOWED.
func TestUDR_RepositoryDataByMSISDNNotAllowed(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := withServiceIndications(buildUDRByMSISDN([]byte{0x51, 0x55, 0x10, 0x00}, DataReferenceRepositoryData), testSI)
	ans := udr(t, h, req)
	requireExperimentalResultCode(t, ans, DiameterErrorOperationNotAllowed)
}

// TS 29.328 §6.1.1.1 step 1 with the AS permissions kept by realm (§6.2,
// Q74 revised): the local realm and hss.ShAuthorizedRealms are allowed (case
// and a trailing dot ignored), any other realm gets
// DIAMETER_ERROR_USER_DATA_CANNOT_BE_READ, for every Data-Reference, before
// the user is looked up.
func TestUDR_AuthorizedRealms(t *testing.T) {
	cases := []struct {
		realm   string
		allowed bool
	}{
		{"test.net", true},
		{"ims.mnc001.mcc001.3gppnetwork.org", true},
		{"IMS.mnc001.mcc001.3gppnetwork.org.", true},
		{"other.example", false},
	}
	for _, tc := range cases {
		for _, ref := range []int32{DataReferenceRepositoryData, DataReferenceIMSUserState} {
			store := newRepoStore()
			h := handlersWithRealms(store, "ims.mnc001.mcc001.3gppnetwork.org")
			req := withServiceIndications(buildUDRByPublicIdentity(testTelPlus, ref), testSI)
			ans := udr(t, h, setOriginRealm(req, tc.realm))
			if tc.allowed {
				requireResultCode(t, ans, diam.Success)
				continue
			}
			requireExperimentalResultCode(t, ans, DiameterErrorUserDataCannotBeRead)
			if len(store.msisdnLookups) != 0 {
				t.Fatalf("realm %s: user looked up before the permission check", tc.realm)
			}
		}
	}
}

// TS 29.328 §6.1.1.1 step 2a: a User-Name that is not the subscriber's
// Private Identity: DIAMETER_ERROR_IDENTITIES_DONT_MATCH; the right one
// passes.
func TestUDR_UserNameMustMatch(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := repoUDR(testSI)
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("001010000000002@ims.mnc001.mcc001.3gppnetwork.org"))
	requireExperimentalResultCode(t, udr(t, h, req), DiameterErrorIdentitiesDontMatch)

	req = repoUDR(testSI)
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(testIMSI+"@ims.mnc001.mcc001.3gppnetwork.org"))
	requireResultCode(t, udr(t, h, req), diam.Success)
}

// requireShFeatureList checks the answer's Supported-Features: Vendor-Id
// 10415, Feature-List-ID 1, Feature-List want, no M bit.
func requireShFeatureList(t *testing.T, ans *diam.Message, want uint32) {
	t.Helper()
	sf := findAVPDirect(ans, avp.SupportedFeatures, Vendor3GPP)
	if sf == nil {
		t.Fatal("answer has no Supported-Features")
	}
	if sf.Flags&avp.Mbit != 0 {
		t.Fatal("Supported-Features in an answer has the M bit (TS 29.229 §7.2.1)")
	}
	var vendor, id, list uint32
	var haveList bool
	for _, a := range sf.Data.(*diam.GroupedAVP).AVP {
		switch a.Code {
		case avp.VendorID:
			vendor = uint32(a.Data.(datatype.Unsigned32))
		case avp.FeatureListID:
			id = uint32(a.Data.(datatype.Unsigned32))
		case avp.FeatureList:
			list, haveList = uint32(a.Data.(datatype.Unsigned32)), true
		}
	}
	if vendor != Vendor3GPP || id != 1 || !haveList || list != want {
		t.Fatalf("Supported-Features = vendor %d, id %d, list %d (present %v); want 10415, 1, %d", vendor, id, list, haveList, want)
	}
}

// TS 29.229 §7.2.1 (Q100): a feature required with the M bit that UDR does
// not support (Update-Eff, bit 1) gets DIAMETER_ERROR_FEATURE_UNSUPPORTED
// with Supported-Features Feature-List-ID 1 and the UDR list, Notif-Eff
// (TS 29.329 table 7.1.1 bit 0, SH-3b); Notif-Eff required is served.
func TestUDR_MandatoryFeatureUnsupported(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	ans := udr(t, h, withSupportedFeatures(repoUDR(testSI), true, 1<<1))
	requireExperimentalResultCode(t, ans, DiameterErrorFeatureUnsupported)
	requireShFeatureList(t, ans, featureNotifEff)
	if len(store.lookups) != 0 || len(store.msisdnLookups) != 0 {
		t.Fatal("request processed despite the unsupported feature")
	}
	ans = udr(t, h, withSupportedFeatures(repoUDR(testSI), true, featureNotifEff))
	requireResultCode(t, ans, diam.Success)
	requireShFeatureList(t, ans, featureNotifEff)
}

// TS 29.229 §7.2.1: the UDA lists "the complete set of features that it
// supports" (Notif-Eff) whether or not the request has Supported-Features:
// bullet 1 with them, bullet 2 without (the HSS supports a feature).
func TestUDR_SupportedFeaturesAlwaysInAnswer(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	for _, req := range []*diam.Message{
		withSupportedFeatures(repoUDR(testSI), false, 1),
		withSupportedFeatures(repoUDR(testSI), true, 0),
		repoUDR(testSI),
	} {
		ans := udr(t, h, req)
		requireResultCode(t, ans, diam.Success)
		requireShFeatureList(t, ans, featureNotifEff)
	}
}

// TS 29.229 §7.2: "If a feature does not have an effect on constructing an
// application message, the message is by definition compliant with the
// feature." A PUR requiring Notif-Eff (M bit) is processed and the PUA lists
// Notif-Eff, as the UDA and SNA do, with or without Supported-Features in
// the request (operator, Q133). Update-Eff required still gets 5011.
func TestPUR_SupportedFeatures(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	ans := pur(t, h, withSupportedFeatures(buildPUR(testIMPUIMSI, shData("SF-1", "0", "<b/>")), true, featureNotifEff))
	requireResultCode(t, ans, diam.Success)
	requireShFeatureList(t, ans, featureNotifEff)
	if store.rows["SF-1"] == nil {
		t.Fatal("PUR with Notif-Eff not processed")
	}
	ans = pur(t, h, buildPUR(testIMPUIMSI, shData("SF-2", "0", "<b/>")))
	requireResultCode(t, ans, diam.Success)
	requireShFeatureList(t, ans, featureNotifEff)
	ans = pur(t, h, withSupportedFeatures(buildPUR(testIMPUIMSI, shData("SF-3", "0", "<b/>")), true, featureNotifEff|1<<1))
	requireExperimentalResultCode(t, ans, DiameterErrorFeatureUnsupported)
	requireShFeatureList(t, ans, featureNotifEff)
	if store.rows["SF-3"] != nil {
		t.Fatal("PUR processed despite Update-Eff required")
	}
}
