package postgres

import (
	"context"
	"errors"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// applyEmergencyGxSession is ApplyServingAPN for a UE that is not a
// subscriber.
func (s *Store) applyEmergencyGxSession(ctx context.Context, r *models.ServingAPN, rule repository.StoredTimestampRule) error {
	if r.PCRFSessionID == nil || *r.PCRFSessionID == "" {
		return errors.New("emergency Gx session without a session ID")
	}
	rec := models.EmergencyGxSession{
		PCRFSessionID: *r.PCRFSessionID, APNID: r.APNID, APNName: r.APNName, IPVersion: r.IPVersion,
		UEIP: r.UEIP, UEIPv6Prefix: r.UEIPv6Prefix,
		ServingPGW: r.ServingPGW, ServingPGWTimestamp: r.ServingPGWTimestamp,
		ServingPGWRealm: r.ServingPGWRealm, ServingPGWPeer: r.ServingPGWPeer,
		LastModified: r.LastModified, PCEFRestoration: r.PCEFRestoration, AccessInfo: r.AccessInfo,
	}
	cols := []string{"apn", "apn_name", "ip_version", "ue_ip", "ue_ipv6_prefix", "serving_pgw", "serving_pgw_timestamp",
		"serving_pgw_realm", "serving_pgw_peer", "last_modified", "ip_can_type", "rat_type", "charging_id", "charging_address"}
	if rec.PCEFRestoration != nil { // see ApplyServingAPN
		cols = append(cols, "pcef_restoration")
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "pcrf_session_id"}},
			DoUpdates: clause.AssignmentColumns(cols),
			Where:     conflictWhere("emergency_gx_session.serving_pgw_timestamp", rule, rec.ServingPGWTimestamp),
		}).Create(&rec).Error; err != nil {
			return err
		}
		// serving_apn has one row for a subscriber and APN, so a session whose
		// CCR-T was lost is replaced. Here the address tells: an older session
		// of the APN with the same one has ended.
		if rec.ServingPGWTimestamp == nil {
			return nil
		}
		for _, k := range []struct {
			col string
			v   *string
		}{{"ue_ip", rec.UEIP}, {"ue_ipv6_prefix", rec.UEIPv6Prefix}} {
			if k.v == nil {
				continue
			}
			if err := tx.Where(k.col+" = ? AND apn_name = ? AND pcrf_session_id <> ? AND serving_pgw_timestamp < ?",
				*k.v, rec.APNName, rec.PCRFSessionID, rec.ServingPGWTimestamp).Delete(&models.EmergencyGxSession{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// gxSessionWhere returns the Gx session with a session ID or address, of a
// subscriber or not. If both have the address, the newer session is the one
// that uses it now.
func (s *Store) gxSessionWhere(ctx context.Context, cond, value string) (*models.ServingAPN, error) {
	var rec *models.ServingAPN
	var row models.ServingAPN
	err := s.db.WithContext(ctx).Where(cond, value).First(&row).Error
	if err == nil {
		rec = &row
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	var e models.EmergencyGxSession
	err = s.db.WithContext(ctx).Where(cond, value).Order("serving_pgw_timestamp DESC").Limit(1).Find(&e).Error
	if err != nil {
		return nil, err
	}
	if e.PCRFSessionID != "" && (rec == nil || rec.ServingPGWTimestamp == nil ||
		(e.ServingPGWTimestamp != nil && e.ServingPGWTimestamp.After(*rec.ServingPGWTimestamp))) {
		rec = &models.ServingAPN{
			PCRFSessionID: &e.PCRFSessionID, APNID: e.APNID, APNName: e.APNName, IPVersion: e.IPVersion,
			UEIP: e.UEIP, UEIPv6Prefix: e.UEIPv6Prefix,
			ServingPGW: e.ServingPGW, ServingPGWTimestamp: e.ServingPGWTimestamp,
			ServingPGWRealm: e.ServingPGWRealm, ServingPGWPeer: e.ServingPGWPeer,
			LastModified: e.LastModified, PCEFRestoration: e.PCEFRestoration, AccessInfo: e.AccessInfo,
		}
	}
	if rec == nil {
		return nil, repository.ErrNotFound
	}
	return rec, nil
}
