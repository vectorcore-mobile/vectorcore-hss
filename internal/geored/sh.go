package geored

// sh.go -- Replication of Sh repository data and subscriptions (SH-5).
//
// Operator decisions Q77 / Q111: both are kept in the database and
// replicated; the node where a change happens (PUR, SNR, PNA, API/UI edit)
// sends the Sh-Notif, using the replicated subscriptions, directly or through
// the DRA. A change replicated in from a peer is written to the store only:
// it never sends an Sh-Notif (these helpers do not reach the Sh handlers).
// No 3GPP clause covers persistence or replication (TS 29.328, TS 23.380).
// Conflicts: the newer change time wins, as for the other GeoRed state.

import (
	"context"
	"errors"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// shReplicaStore is the part of the store Sh replication needs; the
// PostgreSQL / SQLite store implements it (as diameter/sh RepositoryDataStore).
type shReplicaStore interface {
	GetShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string) (*models.ShRepositoryData, error)
	UpdateShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string,
		decide func(current *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error)) error
	ListAllShRepositoryData(ctx context.Context) ([]models.ShRepositoryData, error)
	DeleteShSubscriptionsForData(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication string) error
	GetShSubscription(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication, originHost, userIdentity string) (*models.ShSubscription, error)
	UpsertShSubscription(ctx context.Context, sub *models.ShSubscription) error
	DeleteShSubscription(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication, originHost, userIdentity string) error
	DeleteShSubscriptionsOfAS(ctx context.Context, originHost, userIdentity string) (int64, error)
	ListAllShSubscriptions(ctx context.Context) ([]models.ShSubscription, error)
}

// shRetries bounds the retries of a replicated update that meets a local
// one in progress (the store's try-lock / NOWAIT): the local change is
// replicated the other way, the newer one wins on both nodes.
const (
	shRetries    = 5
	shRetryDelay = 20 * time.Millisecond
)

func shStoreOf(store repository.Repository, log *zap.Logger) shReplicaStore {
	s, ok := store.(shReplicaStore)
	if !ok {
		log.Warn("geored: the store keeps no Sh repository data; Sh event ignored")
	}
	return s
}

// applyShRepositoryData stores or removes replicated repository data when it
// is newer than the local one. A removal also deletes the subscriptions to
// the data, as on the node that removed it (TS 29.328 §6.1.2.1 step 6), but
// sends no Sh-Notif: that node did (Q111).
func applyShRepositoryData(ctx context.Context, store repository.Repository, p PayloadShRepositoryData, log *zap.Logger) {
	st := shStoreOf(store, log)
	if st == nil {
		return
	}
	sub, err := store.GetIMSSubscriberByMSISDN(ctx, p.MSISDN)
	if err != nil {
		return
	}
	at := p.LastModified.UTC()
	applied := false
	for i := 0; ; i++ {
		applied = false
		err = st.UpdateShRepositoryData(ctx, sub.IMSSubscriberID, p.ServiceIndication,
			func(cur *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
				if cur != nil && !at.After(cur.LastModified) {
					return repository.ShRepositoryDataDecision{}, nil // the local one is newer
				}
				applied = true
				if p.ServiceData == nil {
					return repository.ShRepositoryDataDecision{Remove: true}, nil
				}
				return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{
					SequenceNumber: p.SequenceNumber, ServiceData: *p.ServiceData, LastModified: at}}, nil
			})
		if !errors.Is(err, repository.ErrUpdateInProgress) || i == shRetries {
			break
		}
		time.Sleep(shRetryDelay)
	}
	if err != nil {
		log.Warn("geored: sh_repository_data not applied", zap.String("msisdn", p.MSISDN),
			zap.String("service_indication", p.ServiceIndication), zap.Error(err))
		return
	}
	if applied && p.ServiceData == nil {
		if err := st.DeleteShSubscriptionsForData(ctx, sub.IMSSubscriberID, 0, p.ServiceIndication); err != nil {
			log.Warn("geored: subscriptions to removed repository data not deleted", zap.Error(err))
		}
	}
}

// applyShSubscription stores or deletes a replicated subscription when it is
// newer than the local one.
func applyShSubscription(ctx context.Context, store repository.Repository, p PayloadShSubscription, log *zap.Logger) {
	st := shStoreOf(store, log)
	if st == nil {
		return
	}
	sub, err := store.GetIMSSubscriberByMSISDN(ctx, p.MSISDN)
	if err != nil {
		return
	}
	at := p.LastModified.UTC()
	cur, err := st.GetShSubscription(ctx, sub.IMSSubscriberID, p.DataReference, p.ServiceIndication, p.OriginHost, p.UserIdentity)
	switch {
	case err == nil && !at.After(cur.LastModified):
		return // the local one is newer
	case err != nil && !errors.Is(err, repository.ErrNotFound):
		log.Warn("geored: sh_subscription not applied", zap.Error(err))
		return
	}
	if p.Deleted {
		err = st.DeleteShSubscription(ctx, sub.IMSSubscriberID, p.DataReference, p.ServiceIndication, p.OriginHost, p.UserIdentity)
	} else {
		err = st.UpsertShSubscription(ctx, &models.ShSubscription{
			IMSSubscriberID: sub.IMSSubscriberID, DataReference: p.DataReference, ServiceIndication: p.ServiceIndication,
			OriginHost: p.OriginHost, OriginRealm: p.OriginRealm, UserIdentity: p.UserIdentity,
			UserName: p.UserName, ExpiryTime: p.ExpiryTime, LastModified: at,
		})
	}
	if err != nil {
		log.Warn("geored: sh_subscription not applied", zap.Error(err))
	}
}

// applyShSubscriptionsOfAS deletes the subscriptions an AS made for one User
// Identity (PNA with DIAMETER_ERROR_USER_UNKNOWN on the peer).
func applyShSubscriptionsOfAS(ctx context.Context, store repository.Repository, p PayloadShSubscriptionsOfAS, log *zap.Logger) {
	st := shStoreOf(store, log)
	if st == nil {
		return
	}
	if _, err := st.DeleteShSubscriptionsOfAS(ctx, p.OriginHost, p.UserIdentity); err != nil {
		log.Warn("geored: sh subscriptions of AS not deleted", zap.Error(err))
	}
}

// addShSnapshot adds the Sh repository data and subscriptions, keyed by
// MSISDN, to a snapshot.
func addShSnapshot(ctx context.Context, store repository.Repository, imsSubs []models.IMSSubscriber, snap *Snapshot) {
	st, ok := store.(shReplicaStore)
	if !ok {
		return
	}
	msisdn := make(map[int]string, len(imsSubs))
	for _, s := range imsSubs {
		msisdn[s.IMSSubscriberID] = s.MSISDN
	}
	if rows, err := st.ListAllShRepositoryData(ctx); err == nil {
		for _, r := range rows {
			if m, ok := msisdn[r.IMSSubscriberID]; ok {
				data := r.ServiceData
				snap.ShRepositoryData = append(snap.ShRepositoryData, PayloadShRepositoryData{
					MSISDN: m, ServiceIndication: r.ServiceIndication, SequenceNumber: r.SequenceNumber,
					ServiceData: &data, LastModified: r.LastModified,
				})
			}
		}
	}
	if subs, err := st.ListAllShSubscriptions(ctx); err == nil {
		for _, s := range subs {
			if m, ok := msisdn[s.IMSSubscriberID]; ok {
				snap.ShSubscriptions = append(snap.ShSubscriptions, shSubscriptionPayload(m, &s))
			}
		}
	}
}

// shSubscriptionPayload is the payload of a stored subscription.
func shSubscriptionPayload(msisdn string, s *models.ShSubscription) PayloadShSubscription {
	return PayloadShSubscription{
		MSISDN: msisdn, DataReference: s.DataReference, ServiceIndication: s.ServiceIndication,
		OriginHost: s.OriginHost, OriginRealm: s.OriginRealm, UserIdentity: s.UserIdentity,
		UserName: s.UserName, ExpiryTime: s.ExpiryTime, LastModified: s.LastModified,
	}
}

// applySnapshotSh applies a peer's Sh data and subscriptions, newer wins.
// Like the rest of the snapshot it only adds and updates: removals travel as
// events.
func applySnapshotSh(ctx context.Context, store repository.Repository, snap *Snapshot, log *zap.Logger) {
	if len(snap.ShRepositoryData) == 0 && len(snap.ShSubscriptions) == 0 {
		return
	}
	for _, p := range snap.ShRepositoryData {
		applyShRepositoryData(ctx, store, p, log)
	}
	for _, p := range snap.ShSubscriptions {
		applyShSubscription(ctx, store, p, log)
	}
}
