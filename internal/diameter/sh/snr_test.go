package sh

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

const testPrivate = testIMSI + "@ims.mnc001.mcc001.3gppnetwork.org"

// buildSNR is an SNR from as1.test.net for RepositoryData (0) with the given
// Service-Indications.
func buildSNR(identity string, reqType int32, sis ...string) *diam.Message {
	req := diam.NewRequest(CmdSubscribeNotifications, AppIDSh, dict.Default)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("as1.test.net;4;snr"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("as1.test.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("hss.test.net"))
	req.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(identity)),
	}})
	req.NewAVP(avpSubsReqType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(reqType))
	req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(DataReferenceRepositoryData))
	return withServiceIndications(req, sis...)
}

// withOriginHost rebuilds req with another Origin-Host.
func withOriginHost(req *diam.Message, host string) *diam.Message {
	out := diam.NewRequest(req.Header.CommandCode, req.Header.ApplicationID, dict.Default)
	for _, a := range req.AVP {
		if a.Code == avp.OriginHost {
			out.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(host))
			continue
		}
		out.AddAVP(a)
	}
	return out
}

func snr(t *testing.T, h *Handlers, req *diam.Message) *diam.Message {
	t.Helper()
	ans, err := h.SNR(nil, wire(t, req))
	if err != nil {
		t.Fatal(err)
	}
	return ans
}

// capturePNR replaces the PNR sender with one that records each Sh-Notif.
func capturePNR(h *Handlers) *[]pnrRequest {
	var sent []pnrRequest
	h.sendPNR = func(r pnrRequest) { sent = append(sent, r) }
	return &sent
}

// TS 29.328 §6.1.3.1 step 6: subscribe associates the AS with the data,
// DIAMETER_SUCCESS; step 4: no Expiry-Time is an unlimited subscription, with
// no Expiry-Time in the SNA (D10); the identity and Private Identity are kept
// for the Sh-Notif (D13).
func TestSNR_SubscribeUnlimited(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(testPrivate))
	ans := snr(t, h, req)
	requireResultCode(t, ans, diam.Success)
	if findAVPDirect(ans, avpExpiryTime, Vendor3GPP) != nil {
		t.Fatal("SNA of an unlimited subscription carries Expiry-Time")
	}
	if findAVPDirect(ans, avpUserData, Vendor3GPP) != nil {
		t.Fatal("User-Data without Send-Data-Indication")
	}
	if len(store.subs) != 1 {
		t.Fatalf("subscriptions: %d, want 1", len(store.subs))
	}
	s := store.subs[0]
	if s.IMSSubscriberID != testSubID || s.ServiceIndication != testSI || s.OriginHost != "as1.test.net" ||
		s.OriginRealm != "test.net" || s.UserIdentity != testTelPlus || s.ExpiryTime != nil ||
		s.UserName == nil || *s.UserName != testPrivate {
		t.Fatalf("stored %+v", s)
	}
}

// Step 4: a requested Expiry-Time is stored and echoed; a later one replaces
// it (Q78).
func TestSNR_ExpiryTimeEchoedAndReplaced(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	for _, d := range []time.Duration{time.Hour, 48 * time.Hour} {
		exp := time.Now().Add(d).Truncate(time.Second).UTC()
		req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
		req.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(exp))
		ans := snr(t, h, req)
		requireResultCode(t, ans, diam.Success)
		a := findAVPDirect(ans, avpExpiryTime, Vendor3GPP)
		if a == nil || !time.Time(a.Data.(datatype.Time)).Equal(exp) {
			t.Fatalf("SNA Expiry-Time %v, want %v", a, exp)
		}
		if len(store.subs) != 1 || !store.subs[0].ExpiryTime.Equal(exp) {
			t.Fatalf("stored %+v, want one with expiry %v", store.subs, exp)
		}
	}
}

// An Expiry-Time in the past: DIAMETER_INVALID_AVP_VALUE with it in
// Failed-AVP, our choice (Q78, D11). Nothing stored.
func TestSNR_ExpiryTimeInThePast(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(time.Now().Add(-time.Minute)))
	ans := snr(t, h, req)
	requireResultCode(t, ans, diam.InvalidAVPValue)
	if f := failedAVPs(t, ans); len(f) != 1 || f[0].Code != avpExpiryTime {
		t.Fatalf("Failed-AVP %v", f)
	}
	if len(store.subs) != 0 {
		t.Fatal("subscription stored")
	}
}

// Steps 9 and 10: Send-Data-Indication USER_DATA_REQUESTED returns the data.
func TestSNR_SendDataIndication(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avpSendDataIndication, avp.Vbit, Vendor3GPP, datatype.Enumerated(SendDataIndicationUserDataRequested))
	ans := snr(t, h, req)
	requireResultCode(t, ans, diam.Success)
	doc := userDataDoc(t, ans)
	if len(doc.RepositoryData) != 1 || doc.RepositoryData[0].SequenceNumber != 3 ||
		doc.RepositoryData[0].ServiceData == nil || doc.RepositoryData[0].ServiceData.Inner != testServiceData {
		t.Fatalf("User-Data %+v", doc)
	}

	req = buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avpSendDataIndication, avp.Vbit, Vendor3GPP, datatype.Enumerated(0))
	if findAVPDirect(snr(t, h, req), avpUserData, Vendor3GPP) != nil {
		t.Fatal("User-Data with USER_DATA_NOT_REQUESTED")
	}
}

func userDataDoc(t *testing.T, msg *diam.Message) shDataDoc {
	t.Helper()
	a := findAVPDirect(msg, avpUserData, Vendor3GPP)
	if a == nil {
		t.Fatal("missing User-Data")
	}
	var doc shDataDoc
	if err := xml.Unmarshal([]byte(a.Data.(datatype.OctetString)), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// Step 5: no stored data for the Service-Indication is
// DIAMETER_ERROR_SUBS_DATA_ABSENT, for subscribe and unsubscribe (D1).
func TestSNR_SubsDataAbsent(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	for _, rt := range []int32{SubsReqTypeSubscribe, SubsReqTypeUnsubscribe} {
		requireExperimentalResultCode(t, snr(t, h, buildSNR(testTelPlus, rt, "OTHER")), DiameterErrorSubsDataAbsent)
	}
	if len(store.subs) != 0 {
		t.Fatal("subscription stored")
	}
}

// Step 6: unsubscribe removes this AS's subscription only; an absent one is
// DIAMETER_SUCCESS too (D2).
func TestSNR_Unsubscribe(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeUnsubscribe, testSI)), diam.Success)

	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)), diam.Success)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as2.test.net")), diam.Success)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeUnsubscribe, testSI), "AS1.test.net.")), diam.Success)
	if len(store.subs) != 1 || store.subs[0].OriginHost != "as2.test.net" {
		t.Fatalf("subscriptions %+v, want as2 only", store.subs)
	}
}

// Step 1: Sh-Subs-Notif only for RepositoryData (Q109) and from an authorized
// realm (Q74 revised): DIAMETER_ERROR_USER_DATA_CANNOT_BE_NOTIFIED, before
// the user check.
func TestSNR_CannotBeNotified(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	req := diam.NewRequest(CmdSubscribeNotifications, AppIDSh, dict.Default)
	for _, a := range buildSNR("tel:+15550199", SubsReqTypeSubscribe).AVP {
		if a.Code == avpDataReference {
			req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(11))
			continue
		}
		req.AddAVP(a)
	}
	requireExperimentalResultCode(t, snr(t, h, req), DiameterErrorUserDataCannotBeNotified)

	req = setOriginRealm(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "other.example.net")
	requireExperimentalResultCode(t, snr(t, h, req), DiameterErrorUserDataCannotBeNotified)
	h = handlersWithRealms(newRepoStore(), "other.example.net")
	requireResultCode(t, snr(t, h, req), diam.Success)
}

// Steps 2, 2a, 3.
func TestSNR_UserChecks(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	requireExperimentalResultCode(t, snr(t, h, buildSNR("tel:+15550199", SubsReqTypeSubscribe, testSI)), DiameterErrorUserUnknown)

	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String("001010000000002@ims.mnc001.mcc001.3gppnetwork.org"))
	requireExperimentalResultCode(t, snr(t, h, req), DiameterErrorIdentitiesDontMatch)

	byMSISDN := diam.NewRequest(CmdSubscribeNotifications, AppIDSh, dict.Default)
	for _, a := range buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI).AVP {
		if a.Code == avpUserIdentity {
			byMSISDN.NewAVP(avpUserIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avpMSISDN, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString([]byte{0x51, 0x55, 0x10, 0x00})),
			}})
			continue
		}
		byMSISDN.AddAVP(a)
	}
	requireExperimentalResultCode(t, snr(t, h, byMSISDN), DiameterErrorOperationNotAllowed)
}

// Message checks: no Service-Indication for RepositoryData is
// DIAMETER_MISSING_AVP (our choice, as Q75); several Service-Indications or
// Data-References without Notif-Eff are DIAMETER_AVP_OCCURS_TOO_MANY_TIMES
// with the second in Failed-AVP (Q79); an undefined Subs-Req-Type is
// DIAMETER_INVALID_AVP_VALUE; Notif-Eff with the M bit is 5011 (Q100).
func TestSNR_MessageChecks(t *testing.T) {
	h := newShTestHandlers(newRepoStore())
	ans := snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe))
	requireResultCode(t, ans, diam.MissingAVP)
	if f := failedAVPs(t, ans); len(f) != 1 || f[0].Code != avpServiceIndication {
		t.Fatalf("Failed-AVP %v", f)
	}

	ans = snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI, "OTHER"))
	requireResultCode(t, ans, diam.AVPOccursTooManyTimes)
	if f := failedAVPs(t, ans); len(f) != 1 || string(f[0].Data.(datatype.OctetString)) != "OTHER" {
		t.Fatalf("Failed-AVP %v", f)
	}

	req := buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)
	req.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(11))
	requireResultCode(t, snr(t, h, req), diam.AVPOccursTooManyTimes)

	ans = snr(t, h, buildSNR(testTelPlus, 2, testSI))
	requireResultCode(t, ans, diam.InvalidAVPValue)
	if f := failedAVPs(t, ans); len(f) != 1 || f[0].Code != avpSubsReqType {
		t.Fatalf("Failed-AVP %v", f)
	}

	// Update-Eff (bit 1) required: not supported for SNR, 5011 with the SNR
	// list, Notif-Eff (TS 29.229 §7.2.1).
	ans = snr(t, h, withSupportedFeatures(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), true, 1<<1))
	requireExperimentalResultCode(t, ans, avputil.DiameterErrorFeatureUnsupported)
	requireShFeatureList(t, ans, featureNotifEff)
}

// TS 29.328 §6.1.2.1 step 6 and §6.1.4.1: an update by PUR sends an Sh-Notif
// with the new data to every other subscribed AS, with the identity it
// subscribed with and its Private Identity if it gave one (D13); not to the
// AS that made the update for the identity it updated, and not after a subscription expired (§6.1.3.1
// step 4).
func TestPUR_NotifiesSubscribers(t *testing.T) {
	store := newRepoStore()
	h := newShTestHandlers(store)
	sent := capturePNR(h)

	req := withOriginHost(buildSNR(testIMPUIMSI, SubsReqTypeSubscribe, testSI), "as1.test.net")
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(testPrivate))
	requireResultCode(t, snr(t, h, req), diam.Success)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as2.test.net")), diam.Success)
	// as.test.net is the AS that sends the PUR (buildPUR).
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as.test.net")), diam.Success)
	exp := time.Now().Add(time.Hour)
	req = withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as3.test.net")
	req.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(exp))
	requireResultCode(t, snr(t, h, req), diam.Success)
	h.now = func() time.Time { return exp.Add(time.Second) }

	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", "<new/>"))), diam.Success)

	if len(*sent) != 2 {
		t.Fatalf("Sh-Notifs %+v, want to as1 and as2", *sent)
	}
	for _, p := range *sent {
		var doc shDataDoc
		if err := xml.Unmarshal([]byte(p.userData), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.RepositoryData) != 1 || doc.RepositoryData[0].ServiceIndication != testSI ||
			doc.RepositoryData[0].SequenceNumber != 4 || doc.RepositoryData[0].ServiceData == nil ||
			doc.RepositoryData[0].ServiceData.Inner != "<new/>" {
			t.Fatalf("User-Data %s", p.userData)
		}
		switch p.destHost {
		case "as1.test.net":
			if p.publicIdentity != testIMPUIMSI || p.userName == nil || *p.userName != testPrivate || p.destRealm != "test.net" {
				t.Fatalf("PNR to as1 %+v", p)
			}
		case "as2.test.net":
			if p.publicIdentity != testTelPlus || p.userName != nil {
				t.Fatalf("PNR to as2 %+v", p)
			}
		default:
			t.Fatalf("PNR to %s", p.destHost)
		}
	}
	// The expired subscription is gone, the others are kept.
	if len(store.subs) != 3 {
		t.Fatalf("subscriptions %+v, want 3", store.subs)
	}
}

// §6.1.2.1 step 6: "for an alias of that IMS Public User Identity to any AS
// that is subscribed to Notifications for ... that alias": the updating AS
// gets the Sh-Notif for its subscription under an alias, not for the one under
// the identity it updated, which it may write as an equal SIP URI. "Updated"
// is "added, modified or removed" (§6.1.2.1), so also for a removal.
func TestPUR_NotifiesUpdatingASForAlias(t *testing.T) {
	for name, data := range map[string]string{"update": "<new/>", "removal": ""} {
		t.Run(name, func(t *testing.T) {
			h := newShTestHandlers(newRepoStore())
			sent := capturePNR(h)
			// as.test.net, in another case, is the AS of buildPUR.
			for _, id := range []string{testIMPUIMSI, testTelPlus} {
				requireResultCode(t, snr(t, h, withOriginHost(buildSNR(id, SubsReqTypeSubscribe, testSI), "AS.test.net")), diam.Success)
			}
			updated := strings.Replace(testIMPUIMSI, "@ims.", "@IMS.", 1)
			if updated == testIMPUIMSI {
				t.Fatal("test identity has no @ims. domain")
			}
			requireResultCode(t, pur(t, h, buildPUR(updated, shData(testSI, "4", data))), diam.Success)
			if len(*sent) != 1 || (*sent)[0].publicIdentity != testTelPlus || (*sent)[0].destHost != "as.test.net" {
				t.Fatalf("Sh-Notifs %+v, want one, for the alias %s", *sent, testTelPlus)
			}
		})
	}
}

// §6.1.2.1 step 6 and §6.1.4.1: a removal sends RepositoryData without
// ServiceData, with the removing PUR's sequence number (D3), then deletes the
// subscriptions to the removed data (D4).
func TestPUR_RemovalNotifiesThenDeletesSubscriptions(t *testing.T) {
	store := newRepoStore()
	store.rows["OTHER"] = &models.ShRepositoryData{IMSSubscriberID: testSubID, ServiceIndication: "OTHER", SequenceNumber: 1, ServiceData: "<o/>"}
	h := newShTestHandlers(store)
	sent := capturePNR(h)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI)), diam.Success)
	requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, "OTHER")), diam.Success)

	requireResultCode(t, pur(t, h, buildPUR(testTelPlus, shData(testSI, "4", ""))), diam.Success)

	if len(*sent) != 1 {
		t.Fatalf("Sh-Notifs %+v, want 1", *sent)
	}
	want := `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication><SequenceNumber>4</SequenceNumber></RepositoryData></Sh-Data>`
	if (*sent)[0].userData != want {
		t.Fatalf("User-Data %s\nwant %s", (*sent)[0].userData, want)
	}
	if len(store.subs) != 1 || store.subs[0].ServiceIndication != "OTHER" {
		t.Fatalf("subscriptions %+v, want OTHER only", store.subs)
	}
}

// The Sh-Notif message: TS 29.329 §6.1.7 (Vendor-Specific-Application-Id,
// Destination-Host/-Realm, User-Identity, User-Name when given, User-Data).
func TestSendPNRMessage(t *testing.T) {
	conn := &captureConn{}
	h := newShTestHandlers(newShStore())
	h.peers = &peerLookupStub{conns: map[string]diam.Conn{"as1.test.net": conn}}
	h.sendPNRNow(pnrRequest{publicIdentity: testTelPlus, userName: ptr(testPrivate),
		destHost: "as1.test.net", destRealm: "test.net", userData: "<Sh-Data/>"})
	msg := parseWrittenMessage(t, conn)
	if findAVPDirect(msg, avp.VendorSpecificApplicationID, 0) == nil {
		t.Fatal("missing Vendor-Specific-Application-Id")
	}
	if a := findAVPDirect(msg, avp.UserName, 0); a == nil || string(a.Data.(datatype.UTF8String)) != testPrivate {
		t.Fatalf("User-Name %v", a)
	}
	if a := findAVPDirect(msg, avp.DestinationHost, 0); a == nil || string(a.Data.(datatype.DiameterIdentity)) != "as1.test.net" {
		t.Fatalf("Destination-Host %v", a)
	}
	if findAVPDirect(msg, avpUserData, Vendor3GPP) == nil || findAVPDirect(msg, avpUserIdentity, Vendor3GPP) == nil {
		t.Fatal("missing User-Data or User-Identity")
	}
}

// §6.1.4.1: DIAMETER_ERROR_USER_UNKNOWN in the PNA removes all subscriptions
// of that AS for that User Identity (D5).
func TestPNAUserUnknownRemovesSubscriptions(t *testing.T) {
	store := newRepoStore()
	store.rows["OTHER"] = &models.ShRepositoryData{IMSSubscriberID: testSubID, ServiceIndication: "OTHER", SequenceNumber: 1, ServiceData: "<o/>"}
	conn := &captureConn{}
	h := newShTestHandlers(store)
	h.peers = &peerLookupStub{conns: map[string]diam.Conn{"as1.test.net": conn}}
	for _, si := range []string{testSI, "OTHER"} {
		requireResultCode(t, snr(t, h, buildSNR(testTelPlus, SubsReqTypeSubscribe, si)), diam.Success)
	}
	requireResultCode(t, snr(t, h, buildSNR(testIMPUIMSI, SubsReqTypeSubscribe, testSI)), diam.Success)
	requireResultCode(t, snr(t, h, withOriginHost(buildSNR(testTelPlus, SubsReqTypeSubscribe, testSI), "as2.test.net")), diam.Success)

	h.sendPNRNow(pnrRequest{publicIdentity: testTelPlus, destHost: "as1.test.net", destRealm: "test.net", userData: "<Sh-Data/>"})
	sid := string(findAVPDirect(parseWrittenMessage(t, conn), avp.SessionID, 0).Data.(datatype.UTF8String))
	// As a base Result-Code, 5001 is DIAMETER_AVP_UNSUPPORTED: nothing removed.
	h.PNA(nil, buildPNA(sid, 5001))
	if len(store.subs) != 4 {
		t.Fatalf("subscriptions %+v after Result-Code 5001", store.subs)
	}
	conn.buf.Reset()
	h.sendPNRNow(pnrRequest{publicIdentity: testTelPlus, destHost: "as1.test.net", destRealm: "test.net", userData: "<Sh-Data/>"})
	sid = string(findAVPDirect(parseWrittenMessage(t, conn), avp.SessionID, 0).Data.(datatype.UTF8String))
	h.PNA(nil, buildPNAExperimental(sid, DiameterErrorUserUnknown))

	if len(store.subs) != 2 {
		t.Fatalf("subscriptions %+v, want as1 for %s and as2", store.subs, testIMPUIMSI)
	}
	for _, s := range store.subs {
		if s.OriginHost == "as1.test.net" && s.UserIdentity == testTelPlus {
			t.Fatalf("kept %+v", s)
		}
	}
}

// §6.2: an AS whose realm is no longer authorized loses its subscriptions,
// checked at start (Q74 revised).
func TestRemoveUnauthorizedSubscriptions(t *testing.T) {
	store := newRepoStore()
	store.subs = []models.ShSubscription{
		{ShSubscriptionID: 1, OriginHost: "as1.test.net", OriginRealm: "test.net"},
		{ShSubscriptionID: 2, OriginHost: "as2.ims.example.net", OriginRealm: "IMS.example.net."},
		{ShSubscriptionID: 3, OriginHost: "as3.gone.example.net", OriginRealm: "gone.example.net"},
	}
	h := handlersWithRealms(store, "ims.example.net")
	h.RemoveUnauthorizedSubscriptions(context.Background())
	if len(store.subs) != 2 || store.subs[0].ShSubscriptionID != 1 || store.subs[1].ShSubscriptionID != 2 {
		t.Fatalf("subscriptions %+v, want 1 and 2", store.subs)
	}
}

func buildPNAExperimental(sessionID string, code uint32) *diam.Message {
	msg := diam.NewRequest(cmdPNR, AppIDSh, dict.Default).Answer(diam.Success)
	out := diam.NewMessage(msg.Header.CommandCode, msg.Header.CommandFlags, AppIDSh, 1, 1, dict.Default)
	out.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	out.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(code)),
	}})
	out.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("as1.test.net"))
	out.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
	return out
}
