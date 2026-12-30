// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package sh

// Sh-Update (TS 29.328 §6.1.2) of repository data: Profile-Update-Request /
// Answer, command 307 (TS 29.329 §6.1.3, §6.1.4). Based on
// itskimffs/vectorcore-hss commit 1d61c77, with the deviations D6, D7, D8,
// D15, D16, D17 of the plan fixed.

import (
	"context"
	"errors"
	"fmt"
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

// CmdProfileUpdate is the Profile-Update command code (TS 29.329 §6.1.3).
const CmdProfileUpdate = uint32(307)

// shResult is an Experimental-Result-Code a check refuses a request with.
type shResult uint32

func (r shResult) Error() string { return fmt.Sprintf("experimental result %d", uint32(r)) }

// PUR handles a Profile-Update-Request (Sh-Update), under the Sh feature
// negotiation of TS 29.229 §7.2.1: Update-Eff or Update-Eff-Enhance required
// with the M bit gets DIAMETER_ERROR_FEATURE_UNSUPPORTED (Q79). Notif-Eff,
// which has no effect on a PUR, is accepted (TS 29.229 §7.2; Q133).
func (h *Handlers) PUR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	return h.withFeatures(conn, msg, shFeatures, h.pur)
}

func (h *Handlers) pur(_ diam.Conn, msg *diam.Message) (*diam.Message, error) {
	sid := sessionIDOf(msg)
	fail := func(code uint32) *diam.Message {
		return avputil.ConstructFailureAnswer(msg, sid, h.originHost, h.originRealm, code)
	}

	// Checks of the message itself first (as UDR). "{ User-Identity }",
	// "*{ Data-Reference }" and "{ User-Data }" are required by the
	// TS 29.329 §6.1.3 ABNF: RFC 6733 §7.1.5 DIAMETER_MISSING_AVP, with an
	// example of the missing AVP.
	if !hasUserIdentity(msg) {
		h.log.Warn("sh: PUR without User-Identity (DIAMETER_MISSING_AVP)", zap.String("origin_host", originHostOf(msg)))
		return missingUserIdentityAnswer(h, msg, sid), nil
	}
	ref, ok := firstDataReference(msg)
	if !ok {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpDataReference, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(0))), nil
	}
	ud, err := msg.FindAVP(avpUserData, Vendor3GPP)
	if err != nil || ud == nil {
		return failedAVPAnswer(h, msg, sid, diam.MissingAVP,
			diam.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(""))), nil
	}
	// TS 29.329 §6.1.3 NOTE: "More than one Data-Reference AVP may be
	// present in the message only if both the AS and the HSS support the
	// Update-Eff-Enhance feature", which this HSS does not. No code is given:
	// our choice (operator, Q79, D16) DIAMETER_AVP_OCCURS_TOO_MANY_TIMES with
	// the second Data-Reference in Failed-AVP (RFC 6733 §7.1.5).
	if extra := secondInstance(msg, avpDataReference); extra != nil {
		h.log.Warn("sh: PUR with several Data-References (DIAMETER_AVP_OCCURS_TOO_MANY_TIMES)",
			zap.String("origin_host", originHostOf(msg)))
		return failedAVPAnswer(h, msg, sid, diam.AVPOccursTooManyTimes, extra), nil
	}

	// TS 29.328 §6.1.2.1 step 1: "check that the data that is requested to
	// be updated (Sh-Update) by this AS, is allowed to be updated by checking
	// the combination of the identity of the AS ... and the supplied
	// Data-Reference. If the data is not allowed to be updated,
	// Experimental-Result shall be set to
	// DIAMETER_ERROR_USER_DATA_CANNOT_BE_MODIFIED". The AS Permissions List
	// (§6.2) allows Sh-Update of RepositoryData only, the one updatable
	// Data-Reference this HSS serves, to the authorized realms (Q74 revised).
	if !h.asAuthorized(msg) || ref != DataReferenceRepositoryData {
		h.log.Warn("sh: PUR not allowed (DIAMETER_ERROR_USER_DATA_CANNOT_BE_MODIFIED)",
			zap.String("origin_host", originHostOf(msg)), zap.String("origin_realm", originRealmOf(msg)),
			zap.Int32("data_reference", ref))
		return fail(DiameterErrorUserDataCannotBeModified), nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Step 2: "Check that the User Identity in the request exists in the
	// HSS. If not, Experimental-Result shall be set to
	// DIAMETER_ERROR_USER_UNKNOWN".
	identity, byMSISDN, err := h.extractIdentity(msg)
	if err != nil || identity == "" {
		return fail(DiameterErrorUserUnknown), nil
	}
	sub, err := h.lookupIMSSubscriber(ctx, identity)
	if err == repository.ErrNotFound {
		h.log.Warn("sh: PUR unknown identity", zap.String("identity", identity))
		return fail(DiameterErrorUserUnknown), nil
	}
	if err != nil {
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	// Step 2a: the Private User Identity, if received, must correspond to
	// User-Identity, else DIAMETER_ERROR_IDENTITIES_DONT_MATCH (D8).
	if !privateIdentityMatches(msg, sub) {
		h.log.Warn("sh: PUR User-Name does not belong to the User-Identity (DIAMETER_ERROR_IDENTITIES_DONT_MATCH)",
			zap.String("identity", identity))
		return fail(DiameterErrorIdentitiesDontMatch), nil
	}
	// Step 3 and table 7.6.1: RepositoryData is keyed by an IMS Public User
	// Identity or a Public Service Identity, not an MSISDN:
	// DIAMETER_ERROR_OPERATION_NOT_ALLOWED.
	if byMSISDN {
		h.log.Warn("sh: PUR RepositoryData keyed by MSISDN (DIAMETER_ERROR_OPERATION_NOT_ALLOWED)",
			zap.String("identity", identity))
		return fail(DiameterErrorOperationNotAllowed), nil
	}

	// "Within the Sh-Update Request, the keys to determine the updated data
	// are part of the information element Data" (§6.1.2.1): read before
	// step 5, which needs the Service-Indication.
	raw, _ := ud.Data.(datatype.OctetString)
	up, err := parseRepositoryUpdate([]byte(raw))
	if err != nil {
		h.log.Warn("sh: PUR User-Data not recognized (DIAMETER_ERROR_USER_DATA_NOT_RECOGNIZED)",
			zap.String("identity", identity), zap.Error(err))
		return fail(DiameterErrorUserDataNotRecognized), nil
	}
	if h.repoData == nil {
		h.log.Error("sh: PUR but the store keeps no repository data")
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), nil
	}

	// Steps 5 and 6 in the store (UpdateShRepositoryData: step 5,
	// DIAMETER_PRIOR_UPDATE_IN_PROGRESS without waiting, D6).
	var removed bool
	at := h.now().UTC()
	err = h.repoData.UpdateShRepositoryData(ctx, sub.IMSSubscriberID, up.ServiceIndication,
		func(cur *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			d, err := repositoryUpdateDecision(cur, up)
			if d.Store != nil {
				d.Store.LastModified = at
			}
			removed = d.Remove
			return d, err
		})
	var refused shResult
	switch {
	case errors.As(err, &refused):
		h.log.Warn("sh: PUR refused", zap.String("identity", identity),
			zap.String("service_indication", up.ServiceIndication), zap.Int("sequence_number", up.SequenceNumber),
			zap.Uint32("experimental_result", uint32(refused)))
		return fail(uint32(refused)), nil
	case errors.Is(err, repository.ErrUpdateInProgress):
		h.log.Warn("sh: PUR while an update is in progress (DIAMETER_PRIOR_UPDATE_IN_PROGRESS)",
			zap.String("identity", identity), zap.String("service_indication", up.ServiceIndication))
		return fail(DiameterPriorUpdateInProgress), nil
	case err != nil:
		// "If the HSS cannot fulfil the received request for reasons not
		// stated in the above steps, e.g. due to database error, it shall
		// ... set Result-Code to DIAMETER_UNABLE_TO_COMPLY" (§6.1.2.1).
		h.log.Error("sh: PUR store failed", zap.String("identity", identity), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, sid, h.originHost, h.originRealm, diam.UnableToComply), err
	}

	h.log.Info("sh: repository data updated", zap.String("identity", identity),
		zap.String("service_indication", up.ServiceIndication), zap.Int("sequence_number", up.SequenceNumber),
		zap.Bool("removed", removed))
	// §6.1.2.1 step 6: the update or removal "triggers the sending of
	// Sh-Notif messages ... to any other ASs that are subscribed", and for
	// an alias "to any AS that is subscribed" (shUpdater).
	var serviceData *string
	if !removed {
		serviceData = up.ServiceData
	}
	h.notifyRepositoryData(ctx, sub.IMSSubscriberID, up.ServiceIndication, up.SequenceNumber, serviceData,
		&shUpdater{originHost: originHostOf(msg), userIdentity: identity}, false)
	// SH-5: replicate the change; the peer sends no Sh-Notif for it (Q111).
	h.pub.PublishShRepositoryData(geored.PayloadShRepositoryData{MSISDN: sub.MSISDN,
		ServiceIndication: up.ServiceIndication, SequenceNumber: up.SequenceNumber, ServiceData: serviceData, LastModified: at})
	// "Otherwise, the requested operation shall take place and the HSS shall
	// return the Result-Code AVP set to DIAMETER_SUCCESS." No
	// Repository-Data-ID: table 6.1.2.2 has it only for a failed update with
	// Update-Eff (D15).
	return avputil.ConstructSuccessAnswer(msg, sid, h.originHost, h.originRealm, AppIDSh), nil
}

// repositoryUpdateDecision is step 6 of TS 29.328 §6.1.2.1, in its order
// (the size check after the sequence check, D7):
//
// Data stored: "1. Sequence_Number_in_Sh_Update is not equal to 0 2.
// (Sequence_Number_in_Sh_Update - 1) is equal to (Sequence_Number_In_HSS
// modulo 65535)", else DIAMETER_ERROR_TRANSPARENT_DATA_OUT_OF_SYNC; then
// with Service Data, more than the HSS accepts is DIAMETER_ERROR_TOO_MUCH_DATA,
// else the data and sequence number are updated; without Service Data the
// data is removed.
//
// No data stored: "If the sequence number is not set to 0,
// Experimental-Result shall be set to DIAMETER_ERROR_TRANSPARENT_DATA_OUT_OF_SYNC";
// without Service Data "DIAMETER_ERROR_OPERATION_NOT_ALLOWED"; too much data
// DIAMETER_ERROR_TOO_MUCH_DATA; else the data is stored (sequence number 0).
func repositoryUpdateDecision(cur *models.ShRepositoryData, up *repositoryUpdate) (repository.ShRepositoryDataDecision, error) {
	if cur != nil {
		if up.SequenceNumber == 0 || up.SequenceNumber-1 != cur.SequenceNumber%65535 {
			return repository.ShRepositoryDataDecision{}, shResult(DiameterErrorTransparentDataOutOfSync)
		}
		if up.ServiceData == nil {
			return repository.ShRepositoryDataDecision{Remove: true}, nil
		}
	} else {
		if up.SequenceNumber != 0 {
			return repository.ShRepositoryDataDecision{}, shResult(DiameterErrorTransparentDataOutOfSync)
		}
		if up.ServiceData == nil {
			return repository.ShRepositoryDataDecision{}, shResult(DiameterErrorOperationNotAllowed)
		}
	}
	// The limit counts the ServiceData content (models.MaxShServiceData, Q94).
	if len(*up.ServiceData) > models.MaxShServiceData {
		return repository.ShRepositoryDataDecision{}, shResult(DiameterErrorTooMuchData)
	}
	return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{
		SequenceNumber: up.SequenceNumber,
		ServiceData:    *up.ServiceData,
	}}, nil
}

// firstDataReference returns the first Data-Reference of the request.
func firstDataReference(msg *diam.Message) (int32, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpDataReference || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.Enumerated); ok {
			return int32(v), true
		}
	}
	return 0, false
}
