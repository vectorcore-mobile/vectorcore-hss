// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh subscriptions to repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package sh

// Sh-Subs-Notif (TS 29.328 §6.1.3): Subscribe-Notifications-Request /
// Answer, command 308 (TS 29.329 §6.1.5, §6.1.6), for repository data
// (Q109). Based on itskimffs/vectorcore-hss commit 8de10a2, with the
// deviations D1, D2, D10, D11, D13, D14 fixed.

import (
	"bytes"
	"context"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// CmdSubscribeNotifications is the Subscribe-Notifications command code
// (TS 29.329 §6.1.5).
const CmdSubscribeNotifications = uint32(308)

// SNR handles a Subscribe-Notifications-Request (Sh-Subs-Notif), under the Sh
// feature negotiation of TS 29.229 §7.2.1 (Notif-Eff supported, SH-3b).
func (h *Handlers) SNR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, shFeatures, h.snr)
}

func (h *Handlers) snr(_ diam.Conn, msg *diam.Message) (*diam.Message, error) {
	sid := sessionIDOf(msg)
	fail := func(code uint32) *diam.Message {
		return avputil.ConstructFailureAnswer(msg, sid, h.originHost, h.originRealm, code)
	}

	// Notif-Eff (TS 29.329 table 7.1.1, bit 0) is in use when the AS
	// indicates it: this HSS supports it for SNR/SNA (withFeatures).
	notifEff := notifEffInUse(msg)

	// Checks of the message itself first (as UDR and PUR).
	//
	// "{ User-Identity }", "{ Subs-Req-Type }" and "*{ Data-Reference }" are
	// required by the TS 29.329 §6.1.5 ABNF: DIAMETER_MISSING_AVP (RFC 6733
	// §7.1.5).
	if !hasUserIdentity(msg) {
		h.log.Warn("sh: SNR without User-Identity (DIAMETER_MISSING_AVP)", zap.String("origin_host", originHostOf(msg)))
		return missingUserIdentityAnswer(h, msg, sid), nil
	}
	reqType, ok := enumeratedAVP(msg, avpSubsReqType)
	if !ok {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpSubsReqType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(0))), nil
	}
	refs := dataReferences(msg)
	if len(refs) == 0 {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(0))), nil
	}
	// Subs-Req-Type has two values (§6.3.6); another is
	// DIAMETER_INVALID_AVP_VALUE with the AVP in Failed-AVP (RFC 6733 §7.1.5).
	if reqType != SubsReqTypeSubscribe && reqType != SubsReqTypeUnsubscribe {
		a, _ := msg.FindAVP(avpSubsReqType, Vendor3GPP)
		return failedAVPAnswer(h, msg, sid, diam.InvalidAVPValue, a), nil
	}
	// Several Data-References, Service-Indications or Identity-Sets are
	// Notif-Eff (TS 29.328 §6.1.3.1 steps 7, 8, 8a: "If the HSS and AS
	// supports the Notif-Eff feature"). Not in use: our choice (operator,
	// Q79) DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with the second one in
	// Failed-AVP (RFC 6733 §7.1.5). In use: each is "a request to establish a
	// separate notification request" (below). Identity-Set keys only
	// IMSPublicIdentity (table 7.6.1), which SNR refuses (step 1), so it is
	// not read.
	if !notifEff {
		for _, code := range []uint32{avpDataReference, avpServiceIndication, avpIdentitySet} {
			if extra := secondInstance(msg, code); extra != nil {
				h.log.Warn("sh: SNR repeats an AVP that needs Notif-Eff (DIAMETER_AVP_OCCURS_TOO_MANY_TIMES)",
					zap.Uint32("avp", code), zap.String("origin_host", originHostOf(msg)))
				return failedAVPAnswer(h, msg, sid, diam.AVPOccursTooManyTimes, extra), nil
			}
		}
	}
	// §6.1.3.1: "If notifications on changes of repository data are
	// requested, Service-Indication shall be present in the request"; no
	// code is given. As for Sh-Pull (operator, Q75): DIAMETER_MISSING_AVP
	// with an empty Service-Indication, our choice. The same
	// Service-Indication twice is one (operator, Q132).
	serviceIndications := distinctServiceIndications(msg)
	if containsInt32(refs, DataReferenceRepositoryData) && len(serviceIndications) == 0 {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpServiceIndication, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(""))), nil
	}
	// An Expiry-Time in the past: no clause gives a code. Our choice
	// (operator, Q78, D11): DIAMETER_INVALID_AVP_VALUE with the Expiry-Time
	// in Failed-AVP (RFC 6733 §7.1.5).
	var expiry *time.Time
	if a, err := msg.FindAVP(avpExpiryTime, Vendor3GPP); err == nil && a != nil {
		t, ok := a.Data.(datatype.Time)
		if !ok || time.Time(t).Before(h.now()) {
			h.log.Warn("sh: SNR Expiry-Time in the past (DIAMETER_INVALID_AVP_VALUE)",
				zap.String("origin_host", originHostOf(msg)))
			return failedAVPAnswer(h, msg, sid, diam.InvalidAVPValue, a), nil
		}
		e := time.Time(t).UTC()
		expiry = &e
	}

	// Step 1: "check that the AS is allowed to subscribe to notifications
	// (Sh-Subs-Notif) for the requested data ... If this AS does not have
	// Sh-Subs-Notif permission for the data referenced, Experimental-Result
	// shall be set to DIAMETER_ERROR_USER_DATA_CANNOT_BE_NOTIFIED". The AS
	// Permissions List (§6.2) allows Sh-Subs-Notif of RepositoryData only,
	// the one Data-Reference this HSS notifies (Q109), to the authorized
	// realms (Q74 revised). With Notif-Eff every Data-Reference is checked;
	// step 7, "If one of them is unsuccessful, the HSS shall return the
	// Result code with the relevant Diameter error indication".
	if !h.asAuthorized(msg) || len(refs) != 1 || refs[0] != DataReferenceRepositoryData {
		h.log.Warn("sh: SNR not allowed (DIAMETER_ERROR_USER_DATA_CANNOT_BE_NOTIFIED)",
			zap.String("origin_host", originHostOf(msg)), zap.String("origin_realm", originRealmOf(msg)),
			zap.Int32s("data_reference", refs))
		return fail(DiameterErrorUserDataCannotBeNotified), nil
	}
	ref := refs[0]

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Step 2: the User Identity must exist (DIAMETER_ERROR_USER_UNKNOWN).
	identity, byMSISDN, err := h.extractIdentity(msg)
	if err != nil || identity == "" {
		return fail(DiameterErrorUserUnknown), nil
	}
	sub, err := h.lookupIMSSubscriber(ctx, identity)
	if err == repository.ErrNotFound {
		h.log.Warn("sh: SNR unknown identity", zap.String("identity", identity))
		return fail(DiameterErrorUserUnknown), nil
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	// Step 2a: DIAMETER_ERROR_IDENTITIES_DONT_MATCH.
	if !privateIdentityMatches(msg, sub) {
		return fail(DiameterErrorIdentitiesDontMatch), nil
	}
	// Step 3, table 7.6.1: an MSISDN is not a key of RepositoryData ("if
	// Notif-Eff is in use: for all the Data-References").
	if byMSISDN {
		return fail(DiameterErrorOperationNotAllowed), nil
	}
	if h.repoData == nil {
		h.log.Error("sh: SNR but the store keeps no repository data")
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), nil
	}

	// Step 5: "If Data-Reference is RepositoryData(0) and the transparent
	// data associated with the Service Indication does not exist in the HSS
	// ... Experimental-Result shall be set to DIAMETER_ERROR_SUBS_DATA_ABSENT"
	// - for subscribe and unsubscribe alike (D1). Step 8: with several
	// Service-Indications, "If one of them is unsuccessful, the HSS shall
	// return the Result code with the relevant Diameter error value and come
	// back to the situation regarding to subscriptions as before the
	// reception of the Sh-Subs-Notif Request": every one is checked before
	// anything is written.
	rows := make([]*models.ShRepositoryData, 0, len(serviceIndications))
	for _, si := range serviceIndications {
		row, err := h.repoData.GetShRepositoryData(ctx, sub.IMSSubscriberID, si)
		if err == repository.ErrNotFound {
			h.log.Warn("sh: SNR for repository data that is not stored (DIAMETER_ERROR_SUBS_DATA_ABSENT)",
				zap.String("identity", identity), zap.String("service_indication", si))
			return fail(DiameterErrorSubsDataAbsent), nil
		}
		if err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		rows = append(rows, row)
	}

	asHost, asRealm := originHostOf(msg), originRealmOf(msg)
	ans := avputil.ConstructSuccessAnswer(msg, sid, h.originHost, h.originRealm, AppIDSh)
	if reqType == SubsReqTypeUnsubscribe {
		// Step 6: "remove the association of the Application Server Identity
		// with the same list" (the list of the data the request identifies:
		// this User Identity's) "... the Result-Code shall be set to
		// DIAMETER_SUCCESS if the operation is successful or if the
		// Application Server Identity was not present in the list" (D2). All
		// Service-Indications in one statement (step 8).
		if err := h.repoData.DeleteShSubscriptions(ctx, sub.IMSSubscriberID, int(ref), serviceIndications, asHost, identity); err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		now := h.now().UTC()
		for _, si := range serviceIndications {
			// SH-5: replicate (Q77).
			h.pub.PublishShSubscription(geored.PayloadShSubscription{MSISDN: sub.MSISDN, DataReference: int(ref),
				ServiceIndication: si, OriginHost: normalizeRealm(asHost), UserIdentity: identity,
				LastModified: now, Deleted: true})
			h.log.Info("sh: unsubscribed from repository data", zap.String("identity", identity),
				zap.String("as", asHost), zap.String("service_indication", si))
		}
	} else {
		// Step 6: "associate the Application Server Identity with the list
		// of entities that need to be notified". Step 4: a requested Expiry
		// Time is kept and echoed ("the HSS should also include in the
		// Sh-Subs-Notif Response an Expiry Time IE"), replacing a stored one;
		// none is "an unlimited subscription", with no Expiry-Time in the
		// answer (D10, Q78; no cap). One-Time-Notification "is only
		// applicable to UE reachability for IP" (TS 29.329 §6.3.22): not
		// used for repository data. All Service-Indications in one statement
		// (step 8).
		now := h.now().UTC()
		subs := make([]*models.ShSubscription, 0, len(serviceIndications))
		for _, si := range serviceIndications {
			subs = append(subs, &models.ShSubscription{
				IMSSubscriberID:   sub.IMSSubscriberID,
				DataReference:     int(ref),
				ServiceIndication: si,
				OriginHost:        asHost,
				OriginRealm:       asRealm,
				UserIdentity:      identity,
				UserName:          userNameOf(msg),
				ExpiryTime:        expiry,
				LastModified:      now,
			})
		}
		if err := h.repoData.UpsertShSubscriptions(ctx, subs); err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		for _, s := range subs {
			// SH-5: replicate (Q77); the peer notifies this AS of changes
			// made there (Q111).
			h.pub.PublishShSubscription(geored.PayloadShSubscription{MSISDN: sub.MSISDN, DataReference: s.DataReference,
				ServiceIndication: s.ServiceIndication, OriginHost: normalizeRealm(s.OriginHost), OriginRealm: s.OriginRealm,
				UserIdentity: s.UserIdentity, UserName: s.UserName, ExpiryTime: s.ExpiryTime, LastModified: s.LastModified})
			h.log.Info("sh: subscribed to repository data", zap.String("identity", identity),
				zap.String("as", asHost), zap.String("service_indication", s.ServiceIndication))
		}
		if expiry != nil {
			ans.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(*expiry))
		}
	}

	// Steps 9 and 10: with Send-Data-Indication USER_DATA_REQUESTED "the HSS
	// should include the data pertinent to the requested Data Reference in
	// the User-Data AVP and if the HSS supports the Notif-Eff feature, the
	// HSS should include the data pertinent to all the requested Data
	// References" (table 6.1.3.2): one Sh-Data with a RepositoryData per
	// Service-Indication, all stored (step 5). Each row was read in one
	// statement (step 9: no corrupted data).
	if sdi, ok := enumeratedAVP(msg, avpSendDataIndication); ok && sdi == SendDataIndicationUserDataRequested {
		var b bytes.Buffer
		for _, row := range rows {
			writeRepositoryData(&b, row.ServiceIndication, row.SequenceNumber, &row.ServiceData)
		}
		ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(ims.ShDataDocument(b.String())))
	}
	return ans, nil
}

// enumeratedAVP returns the first 3GPP AVP of a code as an Enumerated.
func enumeratedAVP(msg *diam.Message, code uint32) (int32, bool) {
	for _, a := range msg.AVP {
		if a.Code != code || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.Enumerated); ok {
			return int32(v), true
		}
	}
	return 0, false
}

// userNameOf returns the request's User-Name (the Private Identity), if any.
func userNameOf(msg *diam.Message) *string {
	a, err := msg.FindAVP(avp.UserName, 0)
	if err != nil || a == nil {
		return nil
	}
	if v, ok := a.Data.(datatype.UTF8String); ok {
		s := string(v)
		return &s
	}
	return nil
}
