package postgres

// Sh repository data (TS 29.328 §7.6.1). Based on itskimffs/vectorcore-hss
// commit 1d61c77.

import (
	"context"
	"errors"

	"gorm.io/gorm"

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

// DeleteIMSSubscriberTx deletes an IMS subscriber and the Sh repository data
// stored for it in one transaction: the data has no other owner.
func DeleteIMSSubscriberTx(tx *gorm.DB, sub *models.IMSSubscriber) error {
	if err := tx.Where("ims_subscriber_id = ?", sub.IMSSubscriberID).Delete(&models.ShRepositoryData{}).Error; err != nil {
		return err
	}
	return tx.Delete(sub).Error
}
