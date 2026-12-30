package postgres

import (
	"context"
	"errors"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/svinson1121/vectorcore-hss/internal/metrics"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

type cacheEntry struct {
	value     interface{}
	expiresAt time.Time
}

type Store struct {
	db                 *gorm.DB
	eirNoMatchResponse int
	subCache           sync.Map
	aucCache           sync.Map
	apnCache           sync.Map
	// shUpdating holds the Sh repository data (subscriber + Service-Indication)
	// being updated in this process: the SQLite form of "update in progress"
	// (UpdateShRepositoryData).
	shUpdating sync.Map
}

var _ repository.Repository = (*Store)(nil)

func New(db *gorm.DB, eirNoMatchResponse int) *Store {
	registerMetricsCallbacks(db)
	return &Store{db: db, eirNoMatchResponse: eirNoMatchResponse}
}

// registerMetricsCallbacks installs GORM before/after hooks that record query
// duration into the hss_db_query_duration_seconds histogram.
func registerMetricsCallbacks(db *gorm.DB) {
	type startKey struct{}

	before := func(op string) func(*gorm.DB) {
		return func(d *gorm.DB) {
			d.InstanceSet("hss:start", time.Now())
			d.InstanceSet("hss:op", op)
		}
	}
	after := func(d *gorm.DB) {
		v, ok := d.InstanceGet("hss:start")
		if !ok {
			return
		}
		op, _ := d.InstanceGet("hss:op")
		table := d.Statement.Table
		if table == "" {
			table = "unknown"
		}
		metrics.DBQueryDuration.WithLabelValues(op.(string), table).
			Observe(time.Since(v.(time.Time)).Seconds())
	}

	db.Callback().Query().Before("gorm:query").Register("hss:before_query", before("query"))
	db.Callback().Query().After("gorm:query").Register("hss:after_query", after)
	db.Callback().Create().Before("gorm:create").Register("hss:before_create", before("create"))
	db.Callback().Create().After("gorm:create").Register("hss:after_create", after)
	db.Callback().Update().Before("gorm:update").Register("hss:before_update", before("update"))
	db.Callback().Update().After("gorm:update").Register("hss:after_update", after)
	db.Callback().Delete().Before("gorm:delete").Register("hss:before_delete", before("delete"))
	db.Callback().Delete().After("gorm:delete").Register("hss:after_delete", after)
	db.Callback().Raw().Before("gorm:raw").Register("hss:before_raw", before("raw"))
	db.Callback().Raw().After("gorm:raw").Register("hss:after_raw", after)
}

func (s *Store) InvalidateCache(imsi string) {
	s.subCache.Delete(imsi)
	s.aucCache.Delete(imsi)
}

func (s *Store) GetAUCByIMSI(ctx context.Context, imsi string) (*models.AUC, error) {
	if v, ok := s.aucCache.Load(imsi); ok {
		e := v.(*cacheEntry)
		if time.Now().Before(e.expiresAt) {
			metrics.SubscriberCacheHits.WithLabelValues("auc", "hit").Inc()
			return e.value.(*models.AUC), nil
		}
		s.aucCache.Delete(imsi)
	}
	metrics.SubscriberCacheHits.WithLabelValues("auc", "miss").Inc()
	var auc models.AUC
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&auc).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	s.aucCache.Store(imsi, &cacheEntry{value: &auc, expiresAt: time.Now().Add(60 * time.Second)})
	return &auc, nil
}

func (s *Store) GetAUCByID(ctx context.Context, aucID int) (*models.AUC, error) {
	var auc models.AUC
	if err := s.db.WithContext(ctx).First(&auc, aucID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &auc, nil
}

func (s *Store) GetAlgorithmProfile(ctx context.Context, id int64) (*models.AlgorithmProfile, error) {
	var p models.AlgorithmProfile
	if err := s.db.WithContext(ctx).First(&p, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *Store) AtomicGetAndIncrementSQN(ctx context.Context, aucID int, delta int64) (*models.AUC, error) {
	var row models.AUC
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&row, aucID).Error; err != nil {
			return err
		}
		row.SQN += delta
		return tx.Model(&row).Update("sqn", row.SQN).Error
	})
	if err != nil {
		return nil, err
	}
	if row.IMSI != nil {
		s.InvalidateCache(*row.IMSI)
	}
	return &row, nil
}

func (s *Store) ResyncSQN(ctx context.Context, aucID int, newSQN int64) error {
	auc, err := s.GetAUCByID(ctx, aucID)
	if err != nil {
		return err
	}
	if auc.IMSI != nil {
		s.InvalidateCache(*auc.IMSI)
	}
	return s.db.WithContext(ctx).Model(&models.AUC{}).Where("auc_id = ?", aucID).Update("sqn", newSQN).Error
}

// apnCacheTTL is longer than subCache/aucCache's 60s: APN records are
// operator-managed config (APN-AMBR, QCI, charging characteristics, ...)
// that changes far less often than subscriber runtime state, and every
// write path invalidates the affected entry immediately via
// InvalidateAPNCache, so staleness beyond the TTL is bounded regardless.
const apnCacheTTL = 5 * time.Minute

func (s *Store) GetAPNByID(ctx context.Context, apnID int) (*models.APN, error) {
	if v, ok := s.apnCache.Load(apnID); ok {
		e := v.(*cacheEntry)
		if time.Now().Before(e.expiresAt) {
			metrics.SubscriberCacheHits.WithLabelValues("apn", "hit").Inc()
			return e.value.(*models.APN), nil
		}
		s.apnCache.Delete(apnID)
	}
	metrics.SubscriberCacheHits.WithLabelValues("apn", "miss").Inc()
	var apn models.APN
	if err := s.db.WithContext(ctx).First(&apn, apnID).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	s.apnCache.Store(apnID, &cacheEntry{value: &apn, expiresAt: time.Now().Add(apnCacheTTL)})
	return &apn, nil
}

// GetAPNsByIDs serves as many ids as possible from apnCache and issues a
// single batched query for the remainder, so a ULR for a subscriber whose
// APNs were already resolved recently (the common case under sustained
// traffic) touches the database not at all.
func (s *Store) GetAPNsByIDs(ctx context.Context, ids []int) ([]models.APN, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]models.APN, 0, len(ids))
	var misses []int
	now := time.Now()
	for _, id := range ids {
		v, ok := s.apnCache.Load(id)
		if !ok {
			misses = append(misses, id)
			continue
		}
		e := v.(*cacheEntry)
		if now.After(e.expiresAt) {
			s.apnCache.Delete(id)
			misses = append(misses, id)
			continue
		}
		out = append(out, *e.value.(*models.APN))
	}
	metrics.SubscriberCacheHits.WithLabelValues("apn", "hit").Add(float64(len(out)))
	metrics.SubscriberCacheHits.WithLabelValues("apn", "miss").Add(float64(len(misses)))
	if len(misses) == 0 {
		return out, nil
	}
	var fetched []models.APN
	if err := s.db.WithContext(ctx).Where("apn_id IN ?", misses).Find(&fetched).Error; err != nil {
		return nil, err
	}
	for i := range fetched {
		a := fetched[i]
		s.apnCache.Store(a.APNID, &cacheEntry{value: &a, expiresAt: now.Add(apnCacheTTL)})
		out = append(out, a)
	}
	return out, nil
}

// InvalidateAPNCache must be called by every APN write path (create,
// update, delete) so a config change made via the REST API is visible to
// the next S6a/Gx request rather than serving a stale apnCache entry for up
// to apnCacheTTL.
func (s *Store) InvalidateAPNCache(apnID int) {
	s.apnCache.Delete(apnID)
}

func (s *Store) GetSubscriberByIMSI(ctx context.Context, imsi string) (*models.Subscriber, error) {
	if v, ok := s.subCache.Load(imsi); ok {
		e := v.(*cacheEntry)
		if time.Now().Before(e.expiresAt) {
			metrics.SubscriberCacheHits.WithLabelValues("subscriber", "hit").Inc()
			return e.value.(*models.Subscriber), nil
		}
		s.subCache.Delete(imsi)
	}
	metrics.SubscriberCacheHits.WithLabelValues("subscriber", "miss").Inc()
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&sub).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	s.subCache.Store(imsi, &cacheEntry{value: &sub, expiresAt: time.Now().Add(60 * time.Second)})
	return &sub, nil
}

func (s *Store) GetSubscriberByMSISDN(ctx context.Context, msisdn string) (*models.Subscriber, error) {
	metrics.SubscriberCacheHits.WithLabelValues("subscriber", "miss").Inc()
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("msisdn = ?", msisdn).First(&sub).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &sub, nil
}

// replaceRule limits an update of replicated state to a row whose timestamp
// column allows it (repository.StoredTimestampRule). A row that is kept is not
// an error.
func replaceRule(q *gorm.DB, column string, rule repository.StoredTimestampRule, ts *time.Time) *gorm.DB {
	if rule == repository.ReplaceAlways {
		return q
	}
	if ts == nil {
		return q.Where(column + " IS NULL")
	}
	op := "<"
	if rule == repository.ReplaceUnlessNewer {
		op = "<="
	}
	return q.Where("("+column+" IS NULL OR "+column+" "+op+" ?)", ts.UTC())
}

// conflictWhere is replaceRule for the DO UPDATE of an upsert.
func conflictWhere(column string, rule repository.StoredTimestampRule, ts *time.Time) clause.Where {
	if rule == repository.ReplaceAlways {
		return clause.Where{}
	}
	if ts == nil {
		return clause.Where{Exprs: []clause.Expression{clause.Expr{SQL: column + " IS NULL"}}}
	}
	op := "<"
	if rule == repository.ReplaceUnlessNewer {
		op = "<="
	}
	return clause.Where{Exprs: []clause.Expression{
		clause.Expr{SQL: "(" + column + " IS NULL OR " + column + " " + op + " ?)", Vars: []interface{}{ts.UTC()}}}}
}

// utcTime returns t in UTC: SQLite compares timestamps as text, so all must be
// stored with the same offset.
func utcTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Store) UpdateServingSGSN(ctx context.Context, imsi string, update *repository.ServingSGSNUpdate) error {
	s.InvalidateCache(imsi)
	updates := map[string]interface{}{
		"serving_sgsn":           update.ServingSGSN,
		"serving_sgsn_timestamp": utcTime(update.Timestamp),
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi),
		"serving_sgsn_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) UpdateServingAAA(ctx context.Context, imsi string, update *repository.ServingAAAUpdate) error {
	s.InvalidateCache(imsi)
	updates := map[string]interface{}{
		"serving_aaa":           update.ServingAAA,
		"serving_aaa_realm":     update.Realm,
		"serving_aaa_timestamp": utcTime(update.Timestamp),
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi),
		"serving_aaa_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) UpdateServingVLR(ctx context.Context, imsi string, update *repository.ServingVLRUpdate) error {
	s.InvalidateCache(imsi)
	updates := map[string]interface{}{
		"serving_vlr":           update.ServingVLR,
		"serving_vlr_timestamp": utcTime(update.Timestamp),
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi),
		"serving_vlr_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) UpdateServingMSC(ctx context.Context, imsi string, update *repository.ServingMSCUpdate) error {
	s.InvalidateCache(imsi)
	updates := map[string]interface{}{
		"serving_msc":           update.ServingMSC,
		"serving_msc_timestamp": utcTime(update.Timestamp),
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi),
		"serving_msc_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) UpdateServingAMF(ctx context.Context, imsi string, update *repository.ServingAMFUpdate) error {
	defer s.InvalidateCache(imsi) // after the write, so that no old copy stays
	updates := map[string]interface{}{
		"serving_amf":              update.ServingAMF,
		"serving_amf_timestamp":    update.Timestamp,
		"serving_amf_instance_id":  update.AMFInstanceID,
		"serving_amf_purged":       nil,
		"serving_amf_registration": update.Registration,
	}
	res := s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi).Updates(updates)
	if res.Error == nil && res.RowsAffected == 0 {
		return repository.ErrNotFound
	}
	return res.Error
}

func (s *Store) ModifyServingAMF(ctx context.Context, imsi, servingAMF string, purged *bool, registration *string) error {
	updates := map[string]any{"serving_amf": servingAMF} // so that there is always one
	if purged != nil {
		updates["serving_amf_purged"] = *purged
	}
	if registration != nil {
		updates["serving_amf_registration"] = *registration
	}
	res := s.db.WithContext(ctx).Model(&models.Subscriber{}).
		Where("imsi = ? AND serving_amf = ?", imsi, servingAMF).
		Updates(updates)
	s.InvalidateCache(imsi)
	if res.Error == nil && res.RowsAffected == 0 {
		return repository.ErrNotFound
	}
	return res.Error
}

func (s *Store) PutAuthEvent(ctx context.Context, rec *models.AuthEvent) error {
	return s.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "imsi"}, {Name: "serving_network_name"}},
		DoUpdates: clause.AssignmentColumns([]string{"auth_event_id", "nf_instance_id", "auth_type", "success", "timestamp"}),
	}).Create(rec).Error
}

func (s *Store) RemoveAuthEvent(ctx context.Context, rec *models.AuthEvent) error {
	res := s.db.WithContext(ctx).Model(&models.AuthEvent{}).
		Where("imsi = ? AND serving_network_name = ? AND auth_event_id = ?", rec.IMSI, rec.ServingNetworkName, rec.AuthEventID).
		Updates(map[string]any{"nf_instance_id": rec.NFInstanceID, "auth_type": rec.AuthType, "success": false, "timestamp": rec.Timestamp})
	if res.Error == nil && res.RowsAffected == 0 {
		return repository.ErrNotFound
	}
	return res.Error
}

func (s *Store) UpsertServingPDUSession(ctx context.Context, rec *models.ServingPDUSession) error {
	return s.db.WithContext(ctx).
		Where(models.ServingPDUSession{IMSI: rec.IMSI, PDUSessionID: rec.PDUSessionID}).
		Assign(*rec).
		FirstOrCreate(rec).Error
}

func (s *Store) DeleteServingPDUSession(ctx context.Context, imsi string, pduSessionID int) error {
	return s.db.WithContext(ctx).
		Where("imsi = ? AND pdu_session_id = ?", imsi, pduSessionID).
		Delete(&models.ServingPDUSession{}).Error
}

func (s *Store) ListServingPDUSessions(ctx context.Context, imsi string) ([]models.ServingPDUSession, error) {
	var rows []models.ServingPDUSession
	err := s.db.WithContext(ctx).Where("imsi = ?", imsi).Find(&rows).Error
	return rows, err
}

func (s *Store) EIRNoMatchResponse() int { return s.eirNoMatchResponse }

func (s *Store) ListEIR(ctx context.Context, out *[]models.EIR) error {
	return s.db.WithContext(ctx).Find(out).Error
}

func (s *Store) UpsertIMSIIMEIHistory(ctx context.Context, imsi, imei, devMake, devModel string, matchResponseCode int) error {
	now := time.Now().UTC()
	record := models.IMSIIMEIHistory{
		IMSI:              imsi,
		IMEI:              imei,
		MatchResponseCode: matchResponseCode,
		Make:              devMake,
		Model:             devModel,
		IMSIIMEITimestamp: &now,
		LastModified:      now.Format(time.RFC3339),
	}
	return s.db.WithContext(ctx).
		Where(models.IMSIIMEIHistory{IMSI: imsi, IMEI: imei}).
		Assign(models.IMSIIMEIHistory{
			MatchResponseCode: matchResponseCode,
			Make:              devMake,
			Model:             devModel,
			IMSIIMEITimestamp: &now,
			LastModified:      now.Format(time.RFC3339),
		}).
		FirstOrCreate(&record).Error
}

func (s *Store) UpdateServingMME(ctx context.Context, imsi string, update *repository.ServingMMEUpdate) error {
	s.InvalidateCache(imsi)
	updates := map[string]interface{}{
		"serving_mme":                update.ServingMME,
		"serving_mme_realm":          update.Realm,
		"serving_mme_peer":           update.Peer,
		"serving_mme_timestamp":      utcTime(update.Timestamp),
		"mme_number_for_mt_sms":      update.MMENumberForMTSMS,
		"mme_registered_for_sms":     update.MMERegisteredForSMS,
		"mme_pcscf_restoration":      update.MMEPCSCFRestoration,
		"sms_register_request":       update.SMSRegisterRequest,
		"sms_registration_timestamp": update.SMSRegistrationTimestamp,
	}
	if update.MCC != nil || update.ClearLocation {
		updates["last_seen_mcc"] = update.MCC
		updates["last_seen_mnc"] = update.MNC
		updates["last_seen_tac"] = update.TAC
		updates["last_seen_enodeb_id"] = update.ENodeBID
		updates["last_seen_cell_id"] = update.CellID
		updates["last_seen_eci"] = update.ECI
		updates["last_location_update_timestamp"] = update.LocationTimestamp
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.Subscriber{}).Where("imsi = ?", imsi),
		"serving_mme_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) GetIMSSubscriberByMSISDN(ctx context.Context, msisdn string) (*models.IMSSubscriber, error) {
	var sub models.IMSSubscriber
	if err := s.db.WithContext(ctx).Where("msisdn = ?", msisdn).First(&sub).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &sub, nil
}

func (s *Store) GetIMSSubscriberByIMSI(ctx context.Context, imsi string) (*models.IMSSubscriber, error) {
	var sub models.IMSSubscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&sub).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &sub, nil
}

func (s *Store) UpdateIMSSCSCF(ctx context.Context, msisdn string, update *repository.IMSSCSCFUpdate) error {
	updates := map[string]interface{}{
		"scscf":            update.SCSCF,
		"scscf_realm":      update.Realm,
		"scscf_peer":       update.Peer,
		"scscf_timestamp":  utcTime(update.Timestamp),
		"scscf_private_id": update.PrivateID,
	}
	if update.RegState != nil {
		updates["scscf_reg_state"] = *update.RegState
	}
	if update.AuthPending != nil {
		updates["scscf_auth_pending"] = *update.AuthPending
	}
	if update.ReassignPending != nil {
		updates["scscf_reassign_pending"] = *update.ReassignPending
	}
	if update.RestorationInfo != nil {
		if len(*update.RestorationInfo) == 0 {
			updates["scscf_restoration_info"] = nil
		} else {
			updates["scscf_restoration_info"] = *update.RestorationInfo
		}
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.IMSSubscriber{}).Where("msisdn = ?", msisdn),
		"scscf_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) UpdateIMSPCSCF(ctx context.Context, msisdn string, update *repository.IMSPCSCFUpdate) error {
	updates := map[string]interface{}{
		"pcscf":           update.PCSCF,
		"pcscf_realm":     update.Realm,
		"pcscf_peer":      update.Peer,
		"pcscf_timestamp": utcTime(update.Timestamp),
	}
	return replaceRule(s.db.WithContext(ctx).Model(&models.IMSSubscriber{}).Where("msisdn = ?", msisdn),
		"pcscf_timestamp", update.Rule, update.Timestamp).Updates(updates).Error
}

func (s *Store) GetIFCProfileByID(ctx context.Context, id int) (*models.IFCProfile, error) {
	var p models.IFCProfile
	if err := s.db.WithContext(ctx).First(&p, id).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &p, nil
}

func (s *Store) GetAPNByName(ctx context.Context, apnName string) (*models.APN, error) {
	var a models.APN
	if err := s.db.WithContext(ctx).Where("apn = ?", apnName).First(&a).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}

func (s *Store) UpsertServingAPN(ctx context.Context, record *models.ServingAPN) error {
	return s.ApplyServingAPN(ctx, record, repository.ReplaceAlways)
}

// ApplyServingAPN stores a Gx session; rule compares its ServingPGWTimestamp
// with that of the stored row. A row that is kept is not an error.
// SubscriberID 0 is a UE that is not a subscriber (models.EmergencyGxSession).
func (s *Store) ApplyServingAPN(ctx context.Context, record *models.ServingAPN, rule repository.StoredTimestampRule) error {
	record.ServingPGWTimestamp = utcTime(record.ServingPGWTimestamp)
	if record.SubscriberID == 0 {
		return s.applyEmergencyGxSession(ctx, record, rule)
	}
	cols := []string{"apn_name", "pcrf_session_id", "ip_version", "ue_ip", "ue_ipv6_prefix", "serving_pgw", "serving_pgw_timestamp", "serving_pgw_realm", "serving_pgw_peer", "last_modified",
		"ip_can_type", "rat_type", "charging_id", "charging_address"}
	// The PCEF's features are negotiated on CCR-I only (TS 29.212 §5.4.1);
	// a CCR-U upsert carries nil and keeps the stored value.
	if record.PCEFRestoration != nil {
		cols = append(cols, "pcef_restoration")
	}
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "subscriber_id"}, {Name: "apn"}},
			DoUpdates: clause.AssignmentColumns(cols),
			Where:     conflictWhere("serving_apn.serving_pgw_timestamp", rule, record.ServingPGWTimestamp),
		}).
		Create(record).Error
}

func (s *Store) GetServingAPNByIMSIAndAPN(ctx context.Context, imsi, apn string) (*models.ServingAPN, error) {
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&sub).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	var rec models.ServingAPN
	if err := s.db.WithContext(ctx).
		Where("subscriber_id = ? AND LOWER(apn_name) = LOWER(?) AND pcrf_session_id IS NOT NULL", sub.SubscriberID, apn).
		First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *Store) UpsertEmergencySubscriber(ctx context.Context, rec *models.EmergencySubscriber) error {
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "imsi"}},
			DoUpdates: clause.AssignmentColumns([]string{"serving_pgw", "serving_pgw_timestamp", "gx_origin_realm", "gx_origin_host", "rat_type", "ip", "last_modified"}),
		}).
		Create(rec).Error
}

func (s *Store) DeleteEmergencySubscriberByIMSI(ctx context.Context, imsi string) error {
	return s.db.WithContext(ctx).
		Where("imsi = ?", imsi).
		Delete(&models.EmergencySubscriber{}).Error
}

func (s *Store) DeleteServingAPNBySession(ctx context.Context, pcrfSessionID string) error {
	return errors.Join(
		s.db.WithContext(ctx).Where("pcrf_session_id = ?", pcrfSessionID).Delete(&models.ServingAPN{}).Error,
		s.db.WithContext(ctx).Where("pcrf_session_id = ?", pcrfSessionID).Delete(&models.EmergencyGxSession{}).Error,
	)
}

func (s *Store) GetServingAPNBySession(ctx context.Context, pcrfSessionID string) (*models.ServingAPN, error) {
	return s.gxSessionWhere(ctx, "pcrf_session_id = ?", pcrfSessionID)
}

func (s *Store) GetServingAPNByIMSI(ctx context.Context, imsi string) (*models.ServingAPN, error) {
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&sub).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	var rec models.ServingAPN
	if err := s.db.WithContext(ctx).
		Where("subscriber_id = ? AND pcrf_session_id IS NOT NULL AND serving_pgw_peer IS NOT NULL", sub.SubscriberID).
		First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *Store) GetServingAPNByMSISDN(ctx context.Context, msisdn string) (*models.ServingAPN, error) {
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("msisdn = ?", msisdn).First(&sub).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	var rec models.ServingAPN
	if err := s.db.WithContext(ctx).
		Where("subscriber_id = ? AND pcrf_session_id IS NOT NULL AND serving_pgw_peer IS NOT NULL", sub.SubscriberID).
		First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *Store) GetServingAPNByIdentity(ctx context.Context, identity string) (*models.ServingAPN, error) {
	var rec models.ServingAPN
	err := s.db.WithContext(ctx).
		Joins("JOIN subscriber ON subscriber.subscriber_id = serving_apn.subscriber_id").
		Where("(subscriber.imsi = ? OR subscriber.msisdn = ?) AND serving_apn.pcrf_session_id IS NOT NULL AND serving_apn.serving_pgw_peer IS NOT NULL", identity, identity).
		First(&rec).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, repository.ErrNotFound
	}
	return &rec, err
}

func (s *Store) GetServingAPNByUEIP(ctx context.Context, ueIP string) (*models.ServingAPN, error) {
	return s.gxSessionWhere(ctx, "ue_ip = ?", ueIP)
}

func (s *Store) GetServingAPNByUEIPv6Prefix(ctx context.Context, prefix string) (*models.ServingAPN, error) {
	return s.gxSessionWhere(ctx, "ue_ipv6_prefix = ?", prefix)
}

func (s *Store) GetAllChargingRules(ctx context.Context) ([]models.ChargingRule, error) {
	var rules []models.ChargingRule
	if err := s.db.WithContext(ctx).Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

func (s *Store) GetChargingRulesByNames(ctx context.Context, names []string) ([]models.ChargingRule, error) {
	var rules []models.ChargingRule
	if err := s.db.WithContext(ctx).Where("rule_name IN ?", names).Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

func (s *Store) GetChargingRulesByIDs(ctx context.Context, ids []int) ([]models.ChargingRule, error) {
	var rules []models.ChargingRule
	if err := s.db.WithContext(ctx).Where("charging_rule_id IN ?", ids).Find(&rules).Error; err != nil {
		return nil, err
	}
	return rules, nil
}

func (s *Store) GetTFTsByGroupID(ctx context.Context, groupID int) ([]models.TFT, error) {
	var tfts []models.TFT
	if err := s.db.WithContext(ctx).Where("tft_group_id = ?", groupID).Find(&tfts).Error; err != nil {
		return nil, err
	}
	return tfts, nil
}

func (s *Store) GetSubscriberRoutingBySubscriberAndAPN(ctx context.Context, subscriberID, apnID int) (*models.SubscriberRouting, error) {
	var r models.SubscriberRouting
	if err := s.db.WithContext(ctx).Where("subscriber_id = ? AND apn_id = ?", subscriberID, apnID).First(&r).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

func (s *Store) GetSubscriberRoutingsBySubscriberAndAPNs(ctx context.Context, subscriberID int, apnIDs []int) ([]models.SubscriberRouting, error) {
	if len(apnIDs) == 0 {
		return nil, nil
	}
	var routings []models.SubscriberRouting
	if err := s.db.WithContext(ctx).Where("subscriber_id = ? AND apn_id IN ?", subscriberID, apnIDs).Find(&routings).Error; err != nil {
		return nil, err
	}
	return routings, nil
}

// ── PGW identity ──────────────────────────────────────────────────────────────

func (s *Store) UpsertPGWIdentity(ctx context.Context, rec *models.PGWIdentity) error {
	rec.APN = models.PGWIdentityAPNKey(rec.APN)
	if rec.UpdatedAt.IsZero() {
		rec.UpdatedAt = time.Now().UTC()
	}
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "subscriber_id"}, {Name: "apn"}},
			DoUpdates: clause.AssignmentColumns([]string{"context_identifier", "mip_home_agent_host", "mip_home_agent_realm",
				"mip_home_agent_ipv4", "mip_home_agent_ipv6", "visited_network_id", "source", "updated_at"}),
		}).
		Create(rec).Error
}

func (s *Store) GetPGWIdentity(ctx context.Context, subscriberID int, apn string) (*models.PGWIdentity, error) {
	var rec models.PGWIdentity
	if err := s.db.WithContext(ctx).
		Where("subscriber_id = ? AND apn = ?", subscriberID, models.PGWIdentityAPNKey(apn)).
		First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &rec, nil
}

func (s *Store) ListPGWIdentitiesBySubscriber(ctx context.Context, subscriberID int) ([]models.PGWIdentity, error) {
	var out []models.PGWIdentity
	if err := s.db.WithContext(ctx).Where("subscriber_id = ?", subscriberID).Order("apn").Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) ListAllPGWIdentities(ctx context.Context) ([]models.PGWIdentity, error) {
	var out []models.PGWIdentity
	if err := s.db.WithContext(ctx).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) DeletePGWIdentity(ctx context.Context, subscriberID int, apn string) error {
	return s.db.WithContext(ctx).
		Where("subscriber_id = ? AND apn = ?", subscriberID, models.PGWIdentityAPNKey(apn)).
		Delete(&models.PGWIdentity{}).Error
}

func (s *Store) GetRoamingRuleByMCCMNC(ctx context.Context, mcc, mnc string) (*models.RoamingRules, error) {
	var rule models.RoamingRules
	if err := s.db.WithContext(ctx).Where("mcc = ? AND mnc = ? AND enabled = true", mcc, mnc).First(&rule).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			return nil, repository.ErrNotFound
		}
		return nil, err
	}
	return &rule, nil
}

// ── GeoRed — snapshot reads ───────────────────────────────────────────────────

func (s *Store) ListAllAUC(ctx context.Context) ([]models.AUC, error) {
	var out []models.AUC
	return out, s.db.WithContext(ctx).Find(&out).Error
}

func (s *Store) ListAllSubscribers(ctx context.Context) ([]models.Subscriber, error) {
	var out []models.Subscriber
	return out, s.db.WithContext(ctx).Find(&out).Error
}

func (s *Store) ListAllIMSSubscribers(ctx context.Context) ([]models.IMSSubscriber, error) {
	var out []models.IMSSubscriber
	return out, s.db.WithContext(ctx).Find(&out).Error
}

func (s *Store) ListAllServingAPN(ctx context.Context) ([]repository.GeoredServingAPN, error) {
	type row struct {
		PCRFSessionID   *string
		IMSI            string
		MSISDN          *string
		APNID           *int
		APNName         *string
		PGWIP           *string `gorm:"column:pgw_ip"`
		UEIP            *string
		PCEFRestoration *bool
		PGWPeer         *string
		PGWRealm        *string
		UEIPv6Prefix    *string `gorm:"column:ue_ipv6_prefix"`
		IPVersion       int
		PGWTimestamp    *time.Time
		models.AccessInfo
	}
	var rows []row
	err := s.db.WithContext(ctx).
		Table("serving_apn sa").
		Select("sa.pcrf_session_id, sub.imsi, sub.msisdn, sa.apn as apn_id, sa.apn_name, sa.serving_pgw as pgw_ip, sa.ue_ip, sa.pcef_restoration, sa.serving_pgw_peer as pgw_peer, sa.serving_pgw_realm as pgw_realm, sa.ue_ipv6_prefix, sa.ip_version, sa.serving_pgw_timestamp as pgw_timestamp, sa.ip_can_type, sa.rat_type, sa.charging_id, sa.charging_address").
		Joins("JOIN subscriber sub ON sub.subscriber_id = sa.subscriber_id").
		Where("sa.pcrf_session_id IS NOT NULL").
		Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]repository.GeoredServingAPN, 0, len(rows))
	for _, r := range rows {
		if r.PCRFSessionID == nil {
			continue
		}
		apnID := r.APNID
		apnName := r.APNName
		out = append(out, repository.GeoredServingAPN{
			PCRFSessionID:   *r.PCRFSessionID,
			IMSI:            r.IMSI,
			MSISDN:          r.MSISDN,
			APNID:           apnID,
			APNName:         apnName,
			PGWIP:           r.PGWIP,
			UEIP:            r.UEIP,
			PCEFRestoration: r.PCEFRestoration,
			PGWPeer:         r.PGWPeer,
			PGWRealm:        r.PGWRealm,
			UEIPv6Prefix:    r.UEIPv6Prefix,
			IPVersion:       r.IPVersion,
			Timestamp:       r.PGWTimestamp,
			AccessInfo:      r.AccessInfo,
		})
	}
	var emergency []models.EmergencyGxSession
	if err := s.db.WithContext(ctx).Find(&emergency).Error; err != nil {
		return nil, err
	}
	for i := range emergency {
		e := &emergency[i]
		out = append(out, repository.GeoredServingAPN{
			PCRFSessionID:   e.PCRFSessionID,
			NoSubscriber:    true,
			APNID:           &e.APNID,
			APNName:         &e.APNName,
			PGWIP:           e.ServingPGW,
			UEIP:            e.UEIP,
			PCEFRestoration: e.PCEFRestoration,
			PGWPeer:         e.ServingPGWPeer,
			PGWRealm:        e.ServingPGWRealm,
			UEIPv6Prefix:    e.UEIPv6Prefix,
			IPVersion:       e.IPVersion,
			Timestamp:       e.ServingPGWTimestamp,
			AccessInfo:      e.AccessInfo,
		})
	}
	return out, nil
}

// ── GeoRed — OAM record apply ─────────────────────────────────────────────────

// The Upsert methods of the OAM records update every provisioned column of a
// stored record. Not updated: its key, and what the HSS stores from signalling
// (serving nodes, last seen location, S-CSCF, SQN), which has its own events.

func (s *Store) UpsertSubscriber(ctx context.Context, rec *models.Subscriber) error {
	s.InvalidateCache(rec.IMSI)
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "imsi"}},
			DoUpdates: clause.AssignmentColumns([]string{"enabled", "auc_id", "default_apn", "apn_list", "msisdn", "alias", "ue_ambr_dl", "ue_ambr_ul", "nam", "access_restriction_data", "roaming_enabled", "subscriber_status", "operator_determined_barring", "nssai", "subscribed_rau_tau_timer", "last_modified"}),
		}).
		Create(rec).Error
}

// RenameSubscriber gives the subscriber with previousIMSI another IMSI.
func (s *Store) RenameSubscriber(ctx context.Context, previousIMSI, imsi string) error {
	defer s.InvalidateCache(previousIMSI)
	defer s.InvalidateCache(imsi)
	return s.db.WithContext(ctx).Model(&models.Subscriber{}).
		Where("imsi = ?", previousIMSI).Update("imsi", imsi).Error
}

// RenameIMSSubscriber gives the IMS subscriber with previousMSISDN another
// MSISDN.
func (s *Store) RenameIMSSubscriber(ctx context.Context, previousMSISDN, msisdn string) error {
	return s.db.WithContext(ctx).Model(&models.IMSSubscriber{}).
		Where("msisdn = ?", previousMSISDN).Update("msisdn", msisdn).Error
}

func (s *Store) DeleteSubscriberByIMSI(ctx context.Context, imsi string) error {
	s.InvalidateCache(imsi)
	return s.db.WithContext(ctx).Where("imsi = ?", imsi).Delete(&models.Subscriber{}).Error
}

func (s *Store) UpsertAUC(ctx context.Context, rec *models.AUC) error {
	// After the write, so that no old copy stays; the IMSI can be another one now.
	defer s.forgetAUC(s.aucIMSI(ctx, rec.AUCID), rec.IMSI)
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "auc_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"ki", "opc", "amf", "iccid", "imsi", "algorithm_profile_id", "authentication_method", "batch_name", "sim_vendor", "esim", "lpa", "pin1", "pin2", "puk1", "puk2", "kid", "psk", "des", "adm1", "algo", "misc1", "misc2", "misc3", "misc4", "last_modified"}),
		}).
		Create(rec).Error
}

// aucIMSI returns the IMSI of a stored AUC record, or nil.
func (s *Store) aucIMSI(ctx context.Context, id int) *string {
	var auc models.AUC
	s.db.WithContext(ctx).Select("imsi").Where("auc_id = ?", id).Limit(1).Find(&auc) // no error for a new record
	return auc.IMSI
}

func (s *Store) forgetAUC(imsis ...*string) {
	for _, imsi := range imsis {
		if imsi != nil {
			s.InvalidateCache(*imsi)
		}
	}
}

func (s *Store) DeleteAUCByID(ctx context.Context, id int) error {
	defer s.forgetAUC(s.aucIMSI(ctx, id))
	return s.db.WithContext(ctx).Delete(&models.AUC{}, id).Error
}

func (s *Store) UpsertAPN(ctx context.Context, rec *models.APN) error {
	defer s.InvalidateAPNCache(rec.APNID)
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "apn_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"apn", "ip_version", "pgw_address", "sgw_address", "charging_characteristics", "apn_ambr_dl", "apn_ambr_ul", "qci", "arp_priority", "arp_preemption_capability", "arp_preemption_vulnerability", "charging_rule_list", "nbiot", "non_ip_pdn", "nidd_scef_id", "nidd_scef_realm", "nidd_mechanism", "nidd_rds", "nidd_preferred_data_mode", "last_modified"}),
		}).
		Create(rec).Error
}

func (s *Store) DeleteAPNByID(ctx context.Context, id int) error {
	defer s.InvalidateAPNCache(id)
	return s.db.WithContext(ctx).Delete(&models.APN{}, id).Error
}

func (s *Store) UpsertIMSSubscriber(ctx context.Context, rec *models.IMSSubscriber) error {
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "msisdn"}},
			DoUpdates: clause.AssignmentColumns([]string{"imsi", "ifc_profile_id", "display_name", "xcap_profile", "sh_profile", "sh_template_path", "last_modified"}),
		}).
		Create(rec).Error
}

func (s *Store) DeleteIMSSubscriberByMSISDN(ctx context.Context, msisdn string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var sub models.IMSSubscriber
		if err := tx.Where("msisdn = ?", msisdn).First(&sub).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		return DeleteIMSSubscriberTx(tx, &sub)
	})
}

func (s *Store) UpsertEIR(ctx context.Context, rec *models.EIR) error {
	return s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "eir_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"imei", "imsi", "regex_mode", "match_response_code", "last_modified"}),
		}).
		Create(rec).Error
}

func (s *Store) DeleteEIRByID(ctx context.Context, id int) error {
	return s.db.WithContext(ctx).Delete(&models.EIR{}, id).Error
}

// ── MWD (S6c) ────────────────────────────────────────────────────────────────

func (s *Store) StoreMWD(ctx context.Context, rec *models.MessageWaitingData) error {
	if rec == nil {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	record := *rec
	record.LastModified = now
	return s.db.WithContext(ctx).
		Where("imsi = ? AND sc_address = ?", record.IMSI, record.SCAddress).
		Assign(models.MessageWaitingData{
			SCOriginHost:           record.SCOriginHost,
			SCOriginRealm:          record.SCOriginRealm,
			SMRPMTI:                record.SMRPMTI,
			MWDStatusFlags:         record.MWDStatusFlags,
			SMSMICorrelationID:     record.SMSMICorrelationID,
			AbsentUserDiagnosticSM: record.AbsentUserDiagnosticSM,
			LastAlertTrigger:       record.LastAlertTrigger,
			LastAlertAttemptAt:     record.LastAlertAttemptAt,
			AlertAttemptCount:      record.AlertAttemptCount,
			LastModified:           now,
		}).
		FirstOrCreate(&record).Error
}

func (s *Store) GetMWDForIMSI(ctx context.Context, imsi string) ([]models.MessageWaitingData, error) {
	var records []models.MessageWaitingData
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).Find(&records).Error; err != nil {
		return nil, err
	}
	return records, nil
}

func (s *Store) ListMWDDueForAlertRetry(ctx context.Context, attemptedBefore time.Time, limit int) ([]models.MessageWaitingData, error) {
	var records []models.MessageWaitingData
	err := s.db.WithContext(ctx).
		Joins("JOIN subscriber ON subscriber.imsi = message_waiting_data.imsi").
		Where("subscriber.mme_registered_for_sms = ?", true).
		Where("subscriber.serving_mme IS NOT NULL AND subscriber.serving_mme <> ''").
		Where("(message_waiting_data.last_alert_attempt_at IS NULL OR message_waiting_data.last_alert_attempt_at < ?)", attemptedBefore.UTC()).
		// Portable NULLS FIRST: false (never attempted) sorts before true.
		Order("message_waiting_data.last_alert_attempt_at IS NOT NULL, message_waiting_data.last_alert_attempt_at, message_waiting_data.id").
		Limit(limit).
		Find(&records).Error
	if err != nil {
		return nil, err
	}
	return records, nil
}

func (s *Store) DeleteMWD(ctx context.Context, imsi, scAddr string) error {
	return s.db.WithContext(ctx).
		Where("imsi = ? AND sc_address = ?", imsi, scAddr).
		Delete(&models.MessageWaitingData{}).Error
}
