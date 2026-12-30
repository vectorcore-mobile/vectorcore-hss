// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh subscriptions to repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package sh

// Sh-Notif (TS 29.328 §6.1.4) of repository data changes. Based on
// itskimffs/vectorcore-hss commit 8de10a2, with D3, D4, D13 fixed and the
// subscriptions read from the database (D14).

import (
	"bytes"
	"context"
	"encoding/xml"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/ims"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// shUpdater is the AS whose Sh-Update changed repository data, and the User
// Identity of that Sh-Update.
type shUpdater struct {
	originHost   string
	userIdentity string
}

// made reports whether a subscription is the updating AS's own to the
// identity it updated, the one no Sh-Notif is sent for. TS 29.328 §6.1.2.1
// step 6: the Sh-Notif goes "to any other ASs that are subscribed to
// Notifications for updates to the service data for that IMS Public User
// Identity", but "for an alias of that IMS Public User Identity to any AS
// that is subscribed to Notifications for updates to the service data for
// that alias": the updating AS included. Identities are the same when equal
// as text or as SIP URIs (RFC 3261 §19.1.4). Stored Origin-Hosts are lower
// case without a trailing dot (postgres.NormalizeDiameterIdentity);
// normalizeRealm is the same form.
func (u *shUpdater) made(originHost, userIdentity string) bool {
	return u != nil && originHost == normalizeRealm(u.originHost) &&
		(userIdentity == u.userIdentity || ims.SIPURIEqual(userIdentity, u.userIdentity))
}

// notifyRepositoryData sends the Sh-Notif for a change of one IMS
// subscriber's repository data to the subscribed ASs. serviceData nil is a
// removal. updatedBy is the AS that made the change (a PUR) and the User
// Identity it updated, nil for a change made in the HSS itself.
// identitiesDeleted: the subscriber's Public
// Identities are deleted with the data (IMS subscriber deleted), so each
// AS's Sh-Notif also names the identity it subscribed with in
// DeletedIdentities.
//
// Run on the node where the change happens, never for a change replicated
// in (operator, Q111).
func (h *Handlers) notifyRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string,
	sequenceNumber int, serviceData *string, updatedBy *shUpdater, identitiesDeleted bool) {
	if h.repoData == nil {
		return
	}
	subs, err := h.repoData.ListShSubscriptions(ctx, imsSubscriberID, int(DataReferenceRepositoryData), serviceIndication)
	if err != nil {
		h.log.Error("sh: no Sh-Notif, the subscriptions cannot be read", zap.Int("ims_subscriber_id", imsSubscriberID),
			zap.String("service_indication", serviceIndication), zap.Error(err))
		return
	}

	// §6.1.4.1: "The keys to the updated data are part of the information
	// element User-Data AVP. When data repository is updated
	// Service-Indication and Sequence Number shall also be part of the
	// information element User-Data." "Removed repository data shall be
	// indicated with RepositoryData element that does not contain
	// ServiceData element"; §6.1.2.1 step 6: "with that Service Indication
	// and Sequence Number to be deleted" - the removing PUR's (D3).
	var b bytes.Buffer
	writeRepositoryData(&b, serviceIndication, sequenceNumber, serviceData)
	repository := b.String()

	now := h.now()
	var expired []int
	for _, s := range subs {
		// §6.1.3.1 step 4: "no notification shall be sent to the AS after
		// the expiration time". An expired subscription is deleted here
		// (our choice: it can never be notified again). Not replicated: a
		// GeoRed peer skips it by the same replicated Expiry-Time.
		if s.ExpiryTime != nil && !s.ExpiryTime.After(now) {
			expired = append(expired, s.ShSubscriptionID)
			continue
		}
		if updatedBy.made(s.OriginHost, s.UserIdentity) {
			continue
		}
		// §6.1.4.1 / table 6.1.4.1: the User Identity subscribed with (so an
		// alias of the updated identity gets its own, §6.1.2.1 step 6), and
		// the Private Identity only if the Sh-Subs-Notif had it (D13).
		h.sendPNR(pnrRequest{
			publicIdentity: s.UserIdentity,
			userName:       s.UserName,
			destHost:       s.OriginHost,
			destRealm:      s.OriginRealm,
			userData:       notifyDocument(repository, s.UserIdentity, identitiesDeleted),
		})
	}
	if len(expired) > 0 {
		if err := h.repoData.DeleteShSubscriptionsByID(ctx, expired); err != nil {
			h.log.Warn("sh: expired subscriptions not deleted", zap.Error(err))
		}
	}
	// §6.1.2.1 step 6: "After sending Sh-Notif messages, the subscriptions to
	// Notifications for the removed Repository Data shall be deleted" (D4),
	// those of the AS that removed it included.
	if serviceData == nil {
		if err := h.repoData.DeleteShSubscriptionsForData(ctx, imsSubscriberID, int(DataReferenceRepositoryData), serviceIndication); err != nil {
			h.log.Error("sh: subscriptions to removed repository data not deleted", zap.Int("ims_subscriber_id", imsSubscriberID),
				zap.String("service_indication", serviceIndication), zap.Error(err))
		}
	}
}

// notifyDocument is the Sh-Data of one Sh-Notif: the RepositoryData element
// and, when the Public Identities are deleted, DeletedIdentities with the
// identity the AS subscribed with. TS 29.328 §6.1.4.1: "Removal of Public
// Identity for which the AS has any active subscription shall be indicated
// in the DeletedIdentities element"; Annex C.1: "If Public Identity(ies) are
// deleted and the AS has any subscription active for the deleted
// identity(ies), the HSS shall notify the AS of the deletion of the
// identity(ies) using the class DeletedIdentities". ShDataType_Rel17.xsd:
// tSh-Data has RepositoryData before Extension (tSh-Data-Extension), whose
// Extension (tSh-Data-Extension2) holds DeletedIdentities (tPublicIdentity:
// IMSPublicIdentity). One document per Service-Indication, the removal and
// the deleted identity together (operator, Q124 a).
func notifyDocument(repository, userIdentity string, identitiesDeleted bool) string {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Sh-Data>`)
	b.WriteString(repository)
	if identitiesDeleted {
		b.WriteString(`<Extension><Extension><DeletedIdentities><IMSPublicIdentity>`)
		_ = xml.EscapeText(&b, []byte(userIdentity))
		b.WriteString(`</IMSPublicIdentity></DeletedIdentities></Extension></Extension>`)
	}
	b.WriteString(`</Sh-Data>`)
	return b.String()
}

// NotifyPublicIdentitiesRemoved handles a change of an IMS subscriber (from
// before to after, with the iFC profile of each) that removes some of its
// Public Identities while the subscriber and its data stay: another MSISDN,
// IMSI or iFC profile, or an iFC profile edited. TS 29.328 §6.1.4.1: "Removal
// of Public Identity for which the AS has any active subscription shall be
// indicated in the DeletedIdentities element"; Annex C.1: "the HSS shall
// notify the AS of the deletion of the identity(ies) using the class
// DeletedIdentities". Each AS gets one Sh-Notif per removed identity it
// subscribed with (and Private Identity it gave, table 6.1.4.1), whatever the
// number of its Service-Indications. The repository data is not removed, so
// there is no RepositoryData element.
//
// Then those subscriptions are deleted: no clause says so, our choice, as the
// User Identity they name does not exist in the HSS any more (§6.1.3.1
// step 2). replicate: also on the GeoRed peers, which send no Sh-Notif
// (operator, Q111); a restore applies to this node only (operator, Q120).
func (h *Handlers) NotifyPublicIdentitiesRemoved(ctx context.Context, before, after *models.IMSSubscriber,
	beforeIFC, afterIFC *models.IFCProfile, replicate bool) {
	if h.repoData == nil {
		return
	}
	subs, err := h.repoData.ListShSubscriptionsOfSubscriber(ctx, before.IMSSubscriberID)
	if err != nil {
		h.log.Error("sh: no Sh-Notif for removed identities, the subscriptions cannot be read",
			zap.Int("ims_subscriber_id", before.IMSSubscriberID), zap.Error(err))
		return
	}
	if len(subs) == 0 {
		return
	}
	had, err := ims.CxPublicIdentities(before, beforeIFC, h.mcc, h.mnc)
	if err == nil {
		var has []ims.PublicIdentity
		if has, err = ims.CxPublicIdentities(after, afterIFC, h.mcc, h.mnc); err == nil {
			h.notifyIdentitiesRemoved(ctx, after.MSISDN, subs, func(identity string) bool {
				if containsIdentity(has, identity) {
					return false
				}
				// An identity that is in neither profile, but that
				// lookupIMSSubscriber finds the subscriber by, is gone when it
				// no longer does.
				return containsIdentity(had, identity) || (identifies(before, identity) && !identifies(after, identity))
			}, replicate)
			return
		}
	}
	h.log.Error("sh: no Sh-Notif for removed identities, cannot read the iFC profile",
		zap.Int("ims_subscriber_id", before.IMSSubscriberID), zap.Error(err))
}

func (h *Handlers) notifyIdentitiesRemoved(ctx context.Context, msisdn string, subs []models.ShSubscription,
	removed func(identity string) bool, replicate bool) {
	type notifKey struct{ host, identity, userName string }
	now := h.now()
	sent := map[notifKey]bool{}
	var ids []int
	var gone []models.ShSubscription
	for _, s := range subs {
		if !removed(s.UserIdentity) {
			continue
		}
		ids = append(ids, s.ShSubscriptionID)
		gone = append(gone, s)
		// §6.1.4.1 "any active subscription"; §6.1.3.1 step 4: none after
		// the expiration time.
		if s.ExpiryTime != nil && !s.ExpiryTime.After(now) {
			continue
		}
		k := notifKey{host: s.OriginHost, identity: s.UserIdentity}
		if s.UserName != nil {
			k.userName = *s.UserName
		}
		if sent[k] {
			continue
		}
		sent[k] = true
		h.sendPNR(pnrRequest{
			publicIdentity: s.UserIdentity,
			userName:       s.UserName,
			destHost:       s.OriginHost,
			destRealm:      s.OriginRealm,
			userData:       notifyDocument("", s.UserIdentity, true),
		})
	}
	if len(ids) == 0 {
		return
	}
	if err := h.repoData.DeleteShSubscriptionsByID(ctx, ids); err != nil {
		h.log.Error("sh: subscriptions of removed identities not deleted", zap.String("msisdn", msisdn), zap.Error(err))
		return
	}
	h.log.Info("sh: subscriptions of removed identities deleted", zap.String("msisdn", msisdn), zap.Int("removed", len(ids)))
	if !replicate {
		return
	}
	for _, s := range gone {
		// The peer has got the change of the subscriber before, so it has them
		// under the MSISDN after it.
		h.pub.PublishShSubscription(geored.PayloadShSubscription{MSISDN: msisdn, DataReference: s.DataReference,
			ServiceIndication: s.ServiceIndication, OriginHost: s.OriginHost, UserIdentity: s.UserIdentity,
			LastModified: now.UTC(), Deleted: true})
	}
}

// containsIdentity reports whether identity is one of ids, equal as text or
// as a SIP URI (RFC 3261 §19.1.4).
func containsIdentity(ids []ims.PublicIdentity, identity string) bool {
	for _, id := range ids {
		if id.Identity == identity || ims.SIPURIEqual(id.Identity, identity) {
			return true
		}
	}
	return false
}

// identifies reports whether lookupIMSSubscriber finds sub by identity.
func identifies(sub *models.IMSSubscriber, identity string) bool {
	n := normalizePublicIdentity(identity)
	return n == normalizePublicIdentity(sub.MSISDN) || (sub.IMSI != nil && n == *sub.IMSI)
}

// RemoveUnauthorizedSubscriptions deletes the subscriptions of ASs whose
// Origin-Realm is no longer authorized (a realm taken out of
// hss.ShAuthorizedRealms, or a changed OriginRealm). TS 29.328 §6.2: "If the
// AS permissions change in a later stage, i.e. the AS does not longer have
// the required permission, the HSS shall remove all the subscription to
// notifications for the AS for which required permissions have been
// prohibited." The list is read at start, so this runs at start (operator,
// Q74 revised). Not replicated: each GeoRed node applies its own list.
func (h *Handlers) RemoveUnauthorizedSubscriptions(ctx context.Context) {
	if h.repoData == nil {
		return
	}
	all, err := h.repoData.ListAllShSubscriptions(ctx)
	if err != nil {
		h.log.Error("sh: subscriptions not checked against ShAuthorizedRealms", zap.Error(err))
		return
	}
	var drop []int
	for _, s := range all {
		if !h.realmAuthorized(s.OriginRealm) {
			drop = append(drop, s.ShSubscriptionID)
		}
	}
	if len(drop) == 0 {
		return
	}
	if err := h.repoData.DeleteShSubscriptionsByID(ctx, drop); err != nil {
		h.log.Error("sh: subscriptions of unauthorized realms not removed", zap.Error(err))
		return
	}
	h.log.Info("sh: subscriptions of realms no longer authorized removed", zap.Int("removed", len(drop)))
}

// NotifyRepositoryDataRemoved sends the removal Sh-Notif for repository data
// removed in the HSS other than by a PUR or ChangeRepositoryData (an IMS
// subscriber deleted, a restore), then deletes the subscriptions to it
// (operator, Q118 c). TS 29.328 §6.1.4.1: "Removed repository data shall be
// indicated with RepositoryData element that does not contain ServiceData
// element"; §6.1.2.1 step 6: "After sending Sh-Notif messages, the
// subscriptions to Notifications for the removed Repository Data shall be
// deleted". The Sequence Number is that of a removal from another entity,
// the stored one plus one (Q116 a). Every subscribed AS is told.
//
// identitiesDeleted: the IMS subscriber, and so its Public Identities, is
// deleted (or gone after a restore); each Sh-Notif then also carries
// DeletedIdentities (§6.1.4.1; operator, Q118 c, Q124 a).
func (h *Handlers) NotifyRepositoryDataRemoved(ctx context.Context, imsSubscriberID int, serviceIndication string, storedSequenceNumber int, identitiesDeleted bool) {
	h.notifyRepositoryData(ctx, imsSubscriberID, serviceIndication, nextSequenceNumber(storedSequenceNumber), nil, nil, identitiesDeleted)
}

// NotifyRepositoryDataRestored sends the Sh-Notif for repository data that a
// restore kept but changed (content or Sequence Number): the restored
// content with the restored Sequence Number, to every subscribed AS
// (operator, Q119 a). TS 29.328 §6.1.4: the HSS notifies the AS of changes
// in the data it subscribed to; §6.1.4.1: "When data repository is updated
// Service-Indication and Sequence Number shall also be part of the
// information element User-Data". The AS then holds the number stored in
// the HSS (TS 29.364 §8.1, "HSS and AS shall use Sequence Number information
// to ensure data synchronization").
func (h *Handlers) NotifyRepositoryDataRestored(ctx context.Context, imsSubscriberID int, serviceIndication string, sequenceNumber int, serviceData string) {
	h.notifyRepositoryData(ctx, imsSubscriberID, serviceIndication, sequenceNumber, &serviceData, nil, false)
}
