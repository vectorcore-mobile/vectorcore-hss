// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh subscriptions to repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package postgres

// Sh subscriptions to notifications (TS 29.328 §6.1.3), kept in the database
// (operator, Q77; the fork kept them in memory).

import (
	"context"
	"errors"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// NormalizeDiameterIdentity is the form an AS Origin-Host is stored and
// compared in: a DiameterIdentity is an FQDN (RFC 6733 §4.3.1), compared
// without case and a trailing dot.
func NormalizeDiameterIdentity(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// UpsertShSubscription stores a subscription, or replaces the stored one of
// the same subscriber, Data-Reference, Service-Indication, AS and User
// Identity (its realm, Private Identity and expiry time: §6.1.3.1 step 4, "the HSS
// should replace the stored expiration time").
func (s *Store) UpsertShSubscription(ctx context.Context, sub *models.ShSubscription) error {
	sub.OriginHost = NormalizeDiameterIdentity(sub.OriginHost)
	// The change time the caller gives (so GeoRed replicates the same
	// value), else now.
	if sub.LastModified.IsZero() {
		sub.LastModified = time.Now().UTC()
	}
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "ims_subscriber_id"}, {Name: "data_reference"}, {Name: "service_indication"}, {Name: "origin_host"}, {Name: "user_identity"}},
		DoUpdates: clause.AssignmentColumns([]string{"origin_realm", "user_name", "expiry_time", "last_modified"}),
	}).Create(sub).Error
}

// DeleteShSubscription removes one AS's subscription made with one User
// Identity; none stored is no error (§6.1.3.1 step 6).
func (s *Store) DeleteShSubscription(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication, originHost, userIdentity string) error {
	return s.db.WithContext(ctx).
		Where("ims_subscriber_id = ? AND data_reference = ? AND service_indication = ? AND origin_host = ? AND user_identity = ?",
			imsSubscriberID, dataReference, serviceIndication, NormalizeDiameterIdentity(originHost), userIdentity).
		Delete(&models.ShSubscription{}).Error
}

// ListShSubscriptions returns the subscriptions to one subscriber's data.
func (s *Store) ListShSubscriptions(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication string) ([]models.ShSubscription, error) {
	var out []models.ShSubscription
	err := s.db.WithContext(ctx).
		Where("ims_subscriber_id = ? AND data_reference = ? AND service_indication = ?", imsSubscriberID, dataReference, serviceIndication).
		Order("sh_subscription_id").Find(&out).Error
	return out, err
}

// DeleteShSubscriptionsForData removes every subscription to one
// subscriber's data.
func (s *Store) DeleteShSubscriptionsForData(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication string) error {
	return s.db.WithContext(ctx).
		Where("ims_subscriber_id = ? AND data_reference = ? AND service_indication = ?", imsSubscriberID, dataReference, serviceIndication).
		Delete(&models.ShSubscription{}).Error
}

// DeleteShSubscriptionsOfAS removes the subscriptions an AS made for one
// User Identity.
func (s *Store) DeleteShSubscriptionsOfAS(ctx context.Context, originHost, userIdentity string) (int64, error) {
	res := s.db.WithContext(ctx).
		Where("origin_host = ? AND user_identity = ?", NormalizeDiameterIdentity(originHost), userIdentity).
		Delete(&models.ShSubscription{})
	return res.RowsAffected, res.Error
}

// DeleteShSubscriptionsByID removes subscriptions by their IDs.
func (s *Store) DeleteShSubscriptionsByID(ctx context.Context, ids []int) error {
	if len(ids) == 0 {
		return nil
	}
	return s.db.WithContext(ctx).Where("sh_subscription_id IN ?", ids).Delete(&models.ShSubscription{}).Error
}

// ListAllShSubscriptions returns every subscription.
func (s *Store) ListAllShSubscriptions(ctx context.Context) ([]models.ShSubscription, error) {
	var out []models.ShSubscription
	err := s.db.WithContext(ctx).Order("sh_subscription_id").Find(&out).Error
	return out, err
}

// GetShSubscription returns one subscription by its key (repository.ErrNotFound
// when there is none).
func (s *Store) GetShSubscription(ctx context.Context, imsSubscriberID, dataReference int, serviceIndication, originHost, userIdentity string) (*models.ShSubscription, error) {
	var out models.ShSubscription
	err := s.db.WithContext(ctx).
		Where("ims_subscriber_id = ? AND data_reference = ? AND service_indication = ? AND origin_host = ? AND user_identity = ?",
			imsSubscriberID, dataReference, serviceIndication, NormalizeDiameterIdentity(originHost), userIdentity).
		First(&out).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, repository.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAllShRepositoryData returns every repository data row (GeoRed snapshot).
func (s *Store) ListAllShRepositoryData(ctx context.Context) ([]models.ShRepositoryData, error) {
	var out []models.ShRepositoryData
	err := s.db.WithContext(ctx).Order("sh_repository_data_id").Find(&out).Error
	return out, err
}
