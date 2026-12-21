// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package postgres

// Sh repository data (TS 29.328 §7.6.1). Based on itskimffs/vectorcore-hss
// commit 1d61c77.

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// GetShRepositoryData returns the repository data stored for an IMS
// subscriber under one Service-Indication, or repository.ErrNotFound.
//
// TS 29.328 §6.1.1.1 step 4 (data being updated) needs no wait here: the row
// is read in one statement, so the result is either the data before or after
// a concurrent update, never a mix ("The HSS shall ensure that the data
// returned is not corrupted by this conflict").
func (s *Store) GetShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string) (*models.ShRepositoryData, error) {
	var row models.ShRepositoryData
	err := s.db.WithContext(ctx).
		Where("ims_subscriber_id = ? AND service_indication = ?", imsSubscriberID, serviceIndication).
		First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, repository.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// DeleteIMSSubscriberTx deletes an IMS subscriber with the Sh repository
// data and subscriptions stored for it, in one transaction: they have no
// other owner.
func DeleteIMSSubscriberTx(tx *gorm.DB, sub *models.IMSSubscriber) error {
	if err := tx.Where("ims_subscriber_id = ?", sub.IMSSubscriberID).Delete(&models.ShRepositoryData{}).Error; err != nil {
		return err
	}
	if err := tx.Where("ims_subscriber_id = ?", sub.IMSSubscriberID).Delete(&models.ShSubscription{}).Error; err != nil {
		return err
	}
	return tx.Delete(sub).Error
}

type shUpdateKey struct {
	sub int
	si  string
}

// UpdateShRepositoryData changes one subscriber's repository data for one
// Service-Indication. decide gets the stored data (nil when there is none)
// and says what to do; an error from decide is returned unchanged and
// nothing is written.
//
// TS 29.328 §6.1.2.1 step 5: "Check whether or not the data that is
// requested to be updated by the AS, as identified by the
// Service-Indication, is currently being updated by another entity. If there
// is an update of the data in progress, Experimental-Result shall be set to
// DIAMETER_PRIOR_UPDATE_IN_PROGRESS". Such an update returns
// repository.ErrUpdateInProgress, without waiting (operator, Q95):
//   - PostgreSQL: SELECT ... FOR UPDATE NOWAIT; a lock not granted
//     (SQLSTATE 55P03 lock_not_available) is an update in progress, and so is
//     a create that loses the race for the unique key (23505
//     unique_violation): another entity created the same data meanwhile.
//   - SQLite (single host): an in-process try-lock per subscriber and
//     Service-Indication.
func (s *Store) UpdateShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string,
	decide func(current *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error)) error {
	postgres := s.db.Dialector.Name() == "postgres"
	if !postgres {
		key := shUpdateKey{imsSubscriberID, serviceIndication}
		if _, busy := s.shUpdating.LoadOrStore(key, struct{}{}); busy {
			return repository.ErrUpdateInProgress
		}
		defer s.shUpdating.Delete(key)
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		q := tx.Where("ims_subscriber_id = ? AND service_indication = ?", imsSubscriberID, serviceIndication)
		if postgres {
			q = q.Clauses(clause.Locking{Strength: "UPDATE", Options: "NOWAIT"})
		}
		var current models.ShRepositoryData
		err := q.First(&current).Error
		found := err == nil
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		var cur *models.ShRepositoryData
		if found {
			cur = &current
		}
		d, err := decide(cur)
		if err != nil {
			return err
		}
		// The change time the caller gives (Store.LastModified, so GeoRed
		// replicates the same value), else now.
		now := time.Now().UTC()
		if d.Store != nil && !d.Store.LastModified.IsZero() {
			now = d.Store.LastModified.UTC()
		}
		switch {
		case d.Remove && found:
			return tx.Delete(&current).Error
		case d.Store == nil:
			return nil
		case found:
			return tx.Model(&current).Updates(map[string]any{
				"sequence_number": d.Store.SequenceNumber,
				"service_data":    d.Store.ServiceData,
				"last_modified":   now,
			}).Error
		default:
			return tx.Create(&models.ShRepositoryData{
				IMSSubscriberID:   imsSubscriberID,
				ServiceIndication: serviceIndication,
				SequenceNumber:    d.Store.SequenceNumber,
				ServiceData:       d.Store.ServiceData,
				LastModified:      now,
			}).Error
		}
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "55P03" || pgErr.Code == "23505") {
		return repository.ErrUpdateInProgress
	}
	return err
}
