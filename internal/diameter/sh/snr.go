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
	"context"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// CmdSubscribeNotifications is the Subscribe-Notifications command code
// (TS 29.329 §6.1.5).
const CmdSubscribeNotifications = uint32(308)

// SNR handles a Subscribe-Notifications-Request (Sh-Subs-Notif), under the Sh
// feature negotiation of TS 29.229 §7.2.1 (Notif-Eff with the M bit: 5011
// until SH-3b).
func (h *Handlers) SNR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, h.snr)
}

func (h *Handlers) snr(_ diam.Conn, msg *diam.Message) (*diam.Message, error) {
	sid := sessionIDOf(msg)
	fail := func(code uint32) *diam.Message {
		return avputil.ConstructFailureAnswer(msg, sid, h.originHost, h.originRealm, code)
	}

	// Checks of the message itself first (as UDR and PUR).
	//
	// "{ Subs-Req-Type }" and "*{ Data-Reference }" are required by the
	// TS 29.329 §6.1.5 ABNF: DIAMETER_MISSING_AVP (RFC 6733 §7.1.5).
	reqType, ok := enumeratedAVP(msg, avpSubsReqType)
	if !ok {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpSubsReqType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(0))), nil
	}
	ref, ok := firstDataReference(msg)
	if !ok {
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
	// supports the Notif-Eff feature"), not in use: our choice (operator,
	// Q79) DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with the second one in
	// Failed-AVP (RFC 6733 §7.1.5).
	for _, code := range []uint32{avpDataReference, avpServiceIndication, avpIdentitySet} {
		if extra := secondInstance(msg, code); extra != nil {
			h.log.Warn("sh: SNR repeats an AVP that needs Notif-Eff (DIAMETER_AVP_OCCURS_TOO_MANY_TIMES)",
				zap.Uint32("avp", code), zap.String("origin_host", originHostOf(msg)))
			return failedAVPAnswer(h, msg, sid, diam.AVPOccursTooManyTimes, extra), nil
		}
	}
	// §6.1.3.1: "If notifications on changes of repository data are
	// requested, Service-Indication shall be present in the request"; no
	// code is given. As for Sh-Pull (operator, Q75): DIAMETER_MISSING_AVP
	// with an empty Service-Indication, our choice.
	serviceIndication, haveSI := firstServiceIndication(msg)
	if ref == DataReferenceRepositoryData && !haveSI {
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
	// realms (Q74 revised).
	if !h.asAuthorized(msg) || ref != DataReferenceRepositoryData {
		h.log.Warn("sh: SNR not allowed (DIAMETER_ERROR_USER_DATA_CANNOT_BE_NOTIFIED)",
			zap.String("origin_host", originHostOf(msg)), zap.String("origin_realm", originRealmOf(msg)),
			zap.Int32("data_reference", ref))
		return fail(DiameterErrorUserDataCannotBeNotified), nil
	}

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
	// Step 3, table 7.6.1: an MSISDN is not a key of RepositoryData.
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
	// - for subscribe and unsubscribe alike (D1).
	row, err := h.repoData.GetShRepositoryData(ctx, sub.IMSSubscriberID, serviceIndication)
	if err == repository.ErrNotFound {
		h.log.Warn("sh: SNR for repository data that is not stored (DIAMETER_ERROR_SUBS_DATA_ABSENT)",
			zap.String("identity", identity), zap.String("service_indication", serviceIndication))
		return fail(DiameterErrorSubsDataAbsent), nil
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	asHost, asRealm := originHostOf(msg), originRealmOf(msg)
	ans := avputil.ConstructSuccessAnswer(msg, sid, h.originHost, h.originRealm, AppIDSh)
	if reqType == SubsReqTypeUnsubscribe {
		// Step 6: "remove the association of the Application Server Identity
		// with the same list" (the list of the data the request identifies:
		// this User Identity's) "... the Result-Code shall be set to
		// DIAMETER_SUCCESS if the operation is successful or if the
		// Application Server Identity was not present in the list" (D2).
		if err := h.repoData.DeleteShSubscription(ctx, sub.IMSSubscriberID, int(ref), serviceIndication, asHost, identity); err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		// SH-5: replicate (Q77).
		h.pub.PublishShSubscription(geored.PayloadShSubscription{MSISDN: sub.MSISDN, DataReference: int(ref),
			ServiceIndication: serviceIndication, OriginHost: normalizeRealm(asHost), UserIdentity: identity,
			LastModified: h.now().UTC(), Deleted: true})
		h.log.Info("sh: unsubscribed from repository data", zap.String("identity", identity),
			zap.String("as", asHost), zap.String("service_indication", serviceIndication))
	} else {
		// Step 6: "associate the Application Server Identity with the list
		// of entities that need to be notified". Step 4: a requested Expiry
		// Time is kept and echoed ("the HSS should also include in the
		// Sh-Subs-Notif Response an Expiry Time IE"), replacing a stored one;
		// none is "an unlimited subscription", with no Expiry-Time in the
		// answer (D10, Q78; no cap). One-Time-Notification "is only
		// applicable to UE reachability for IP" (TS 29.329 §6.3.22): not
		// used for repository data.
		s := &models.ShSubscription{
			IMSSubscriberID:   sub.IMSSubscriberID,
			DataReference:     int(ref),
			ServiceIndication: serviceIndication,
			OriginHost:        asHost,
			OriginRealm:       asRealm,
			UserIdentity:      identity,
			UserName:          userNameOf(msg),
			ExpiryTime:        expiry,
			LastModified:      h.now().UTC(),
		}
		if err := h.repoData.UpsertShSubscription(ctx, s); err != nil {
			return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		// SH-5: replicate (Q77); the peer notifies this AS of changes made
		// there (Q111).
		h.pub.PublishShSubscription(geored.PayloadShSubscription{MSISDN: sub.MSISDN, DataReference: s.DataReference,
			ServiceIndication: s.ServiceIndication, OriginHost: normalizeRealm(s.OriginHost), OriginRealm: s.OriginRealm,
			UserIdentity: s.UserIdentity, UserName: s.UserName, ExpiryTime: s.ExpiryTime, LastModified: s.LastModified})
		if expiry != nil {
			ans.NewAVP(avpExpiryTime, avp.Vbit, Vendor3GPP, datatype.Time(*expiry))
		}
		h.log.Info("sh: subscribed to repository data", zap.String("identity", identity),
			zap.String("as", asHost), zap.String("service_indication", serviceIndication))
	}

	// Steps 9 and 10: with Send-Data-Indication USER_DATA_REQUESTED "the HSS
	// should include the data pertinent to the requested Data Reference in
	// the User-Data AVP" (table 6.1.3.2). The row was read in one statement
	// (step 9: no corrupted data).
	if sdi, ok := enumeratedAVP(msg, avpSendDataIndication); ok && sdi == SendDataIndicationUserDataRequested {
		ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP,
			datatype.OctetString(repositoryDataXML(row.ServiceIndication, row.SequenceNumber, &row.ServiceData)))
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
