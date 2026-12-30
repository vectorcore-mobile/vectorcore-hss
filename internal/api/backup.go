// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data in the API and web UI.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/version"
)

const backupVersion = "1"

// BackupDocument is the full HSS provisioning backup. Runtime state
// (serving_apn, emergency_subscriber) and the TAC device database are excluded.
type BackupDocument struct {
	Version              string                       `json:"version"               doc:"Backup format version — must be \"1\""`
	ExportedAt           time.Time                    `json:"exported_at"           doc:"UTC timestamp of the export"`
	HSSVersion           string                       `json:"hss_version"           doc:"HSS application version at export time"`
	AlgorithmProfiles    []models.AlgorithmProfile    `json:"algorithm_profiles"`
	APNs                 []models.APN                 `json:"apns"`
	ChargingRules        []models.ChargingRule        `json:"charging_rules"`
	TFTs                 []models.TFT                 `json:"tfts"`
	IFCProfiles          []models.IFCProfile          `json:"ifc_profiles"`
	EIR                  []models.EIR                 `json:"eir"`
	RoamingRules         []models.RoamingRules        `json:"roaming_rules"`
	AUCs                 []models.AUC                 `json:"aucs"`
	Subscribers          []models.Subscriber          `json:"subscribers"`
	SubscriberRouting    []models.SubscriberRouting   `json:"subscriber_routing"`
	SubscriberAttributes []models.SubscriberAttribute `json:"subscriber_attributes"`
	IMSSubscribers       []models.IMSSubscriber       `json:"ims_subscribers"`
	// Sh repository data (TS 29.328 §7.6.1) is provisioning data the ASs keep
	// in the HSS; the Sh subscriptions (sh_subscription) are runtime state
	// and are not backed up (operator, Q112).
	ShRepositoryData []models.ShRepositoryData `json:"sh_repository_data"`
}

// BackupResponse wraps BackupDocument with a Content-Disposition download header.
type BackupResponse struct {
	ContentDisposition string `header:"Content-Disposition"`
	Body               BackupDocument
}

// RestoreTableResult reports the delete and insert counts for one table.
type RestoreTableResult struct {
	Table    string `json:"table"    doc:"Table name"`
	Deleted  int64  `json:"deleted"  doc:"Rows wiped"`
	Inserted int    `json:"inserted" doc:"Rows inserted from backup"`
}

// RestoreResponse summarises the outcome of a restore operation.
type RestoreResponse struct {
	Body struct {
		Tables []RestoreTableResult `json:"tables"`
	}
}

func registerBackupRoutes(s *Server, api huma.API) {
	huma.Register(api, huma.Operation{
		OperationID: "export-backup",
		Method:      http.MethodGet,
		Path:        "/oam/backup",
		Summary:     "Export database backup",
		Description: "Exports all HSS provisioning data as a downloadable JSON file. " +
			"Excludes runtime state (serving APN, emergency subscribers) and the TAC device database.",
		Tags: []string{"OAM"},
	}, func(ctx context.Context, _ *struct{}) (*BackupResponse, error) {
		doc, err := buildBackup(s.db)
		if err != nil {
			s.log.Error("backup: export failed", zap.Error(err))
			return nil, huma.Error500InternalServerError("export failed", err)
		}
		filename := fmt.Sprintf("hss-backup-%s.json", doc.ExportedAt.Format("2006-01-02T15-04-05Z"))
		return &BackupResponse{
			ContentDisposition: fmt.Sprintf(`attachment; filename="%s"`, filename),
			Body:               *doc,
		}, nil
	})

	huma.Register(api, huma.Operation{
		OperationID:   "import-restore",
		Method:        http.MethodPost,
		Path:          "/oam/restore",
		Summary:       "Import database backup",
		Description:   "Wipes all HSS provisioning data and restores from the supplied backup document in a single transaction. Runtime state and TAC data are not affected.",
		Tags:          []string{"OAM"},
		DefaultStatus: http.StatusOK,
	}, func(ctx context.Context, in *struct{ Body BackupDocument }) (*RestoreResponse, error) {
		if in.Body.Version != backupVersion {
			return nil, huma.Error422UnprocessableEntity(
				fmt.Sprintf("unsupported backup version %q (expected %q)", in.Body.Version, backupVersion), nil)
		}
		results, err := s.restore(ctx, &in.Body)
		if err != nil {
			s.log.Error("backup: restore failed", zap.Error(err))
			return nil, huma.Error500InternalServerError("restore failed", err)
		}
		if s.cache != nil {
			for _, sub := range in.Body.Subscribers {
				s.cache.InvalidateCache(sub.IMSI)
			}
			for _, auc := range in.Body.AUCs {
				s.forgetAUC(auc.IMSI)
			}
		}
		s.log.Info("backup: restore complete",
			zap.Int("subscribers", len(in.Body.Subscribers)),
			zap.Int("aucs", len(in.Body.AUCs)),
		)
		resp := &RestoreResponse{}
		resp.Body.Tables = results
		return resp, nil
	})
}

// shDataKey names repository data by the MSISDN of its IMS subscriber, so
// data whose subscriber ID now names another subscriber counts as removed.
type shDataKey struct{ msisdn, serviceIndication string }

// shDataByKey reads the repository data with the MSISDN of its subscriber.
func shDataByKey(ctx context.Context, db *gorm.DB) (map[shDataKey]models.ShRepositoryData, error) {
	var subs []models.IMSSubscriber
	if err := db.WithContext(ctx).Select("ims_subscriber_id", "msisdn").Find(&subs).Error; err != nil {
		return nil, err
	}
	msisdn := make(map[int]string, len(subs))
	for _, s := range subs {
		msisdn[s.IMSSubscriberID] = s.MSISDN
	}
	var rows []models.ShRepositoryData
	if err := db.WithContext(ctx).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[shDataKey]models.ShRepositoryData, len(rows))
	for _, r := range rows {
		out[shDataKey{msisdn[r.IMSSubscriberID], r.ServiceIndication}] = r
	}
	return out, nil
}

// restore applies a backup (applyRestore), then handles the Sh repository
// data it removed: each subscribed AS gets the removal Sh-Notif and the
// subscriptions to it are deleted (TS 29.328 §6.1.4.1, §6.1.2.1 step 6;
// operator, Q118 c), not a silent delete. Data it kept but changed (content
// or Sequence Number) gets the Sh-Notif with the restored data (Q119 a).
// Public Identities it removed from a subscriber it kept are notified too
// (§6.1.4.1, DeletedIdentities).
// Subscriptions themselves are not in the backup (Q112); any left without
// data are deleted. A restore applies to this node only (Q120 a).
func (s *Server) restore(ctx context.Context, doc *BackupDocument) ([]RestoreTableResult, error) {
	before, err := shDataByKey(ctx, s.db)
	if err != nil {
		return nil, fmt.Errorf("read sh_repository_data: %w", err)
	}
	subscribed, err := s.subscribedIMSSubscribers(ctx)
	if err != nil {
		return nil, fmt.Errorf("read ims_subscriber: %w", err)
	}
	results, err := applyRestore(s.db, doc)
	if err != nil {
		return nil, err
	}
	after, err := shDataByKey(ctx, s.db)
	if err != nil {
		return nil, fmt.Errorf("read sh_repository_data: %w", err)
	}
	var removed, changed []models.ShRepositoryData
	type rowKey struct {
		sub int
		si  string
	}
	gone := map[rowKey]bool{} // a removed row whose MSISDN is not restored
	var kept []string
	if err := s.db.WithContext(ctx).Model(&models.IMSSubscriber{}).Pluck("msisdn", &kept).Error; err != nil {
		return nil, fmt.Errorf("read ims_subscriber: %w", err)
	}
	restored := make(map[string]bool, len(kept))
	for _, m := range kept {
		restored[m] = true
	}
	for k, r := range before {
		a, ok := after[k]
		switch {
		case !ok || a.IMSSubscriberID != r.IMSSubscriberID:
			removed = append(removed, r)
			// The IMS subscriber (by MSISDN) is not in the backup: its Public
			// Identities are deleted too (Q118 c "same rule", Q124 a).
			gone[rowKey{r.IMSSubscriberID, r.ServiceIndication}] = !restored[k.msisdn]
		case a.SequenceNumber != r.SequenceNumber || a.ServiceData != r.ServiceData:
			changed = append(changed, a)
		}
	}
	s.notifyRepositoryDataRemoved(ctx, removed, func(r models.ShRepositoryData) bool {
		return gone[rowKey{r.IMSSubscriberID, r.ServiceIndication}]
	})
	s.notifyRepositoryDataRestored(ctx, changed)
	if err := s.notifyRestoredIdentities(ctx, subscribed); err != nil {
		return nil, fmt.Errorf("read ims_subscriber: %w", err)
	}
	// Without Sh (no notifier), and for anything else left without data.
	res := s.db.WithContext(ctx).Where(`sh_subscription.data_reference = 0 AND NOT EXISTS (SELECT 1 FROM sh_repository_data d
		WHERE d.ims_subscriber_id = sh_subscription.ims_subscriber_id AND d.service_indication = sh_subscription.service_indication)`).
		Delete(&models.ShSubscription{})
	if res.Error != nil {
		return nil, fmt.Errorf("prune sh_subscription: %w", res.Error)
	}
	results = append(results, RestoreTableResult{Table: "sh_subscription", Deleted: res.RowsAffected})
	return results, nil
}

// buildBackup reads all provisioning tables into a BackupDocument.
func buildBackup(db *gorm.DB) (*BackupDocument, error) {
	doc := &BackupDocument{
		Version:    backupVersion,
		ExportedAt: time.Now().UTC(),
		HSSVersion: version.AppVersion,
	}
	for _, step := range []struct {
		label string
		dest  interface{}
	}{
		{"algorithm_profiles", &doc.AlgorithmProfiles},
		{"apns", &doc.APNs},
		{"charging_rules", &doc.ChargingRules},
		{"tfts", &doc.TFTs},
		{"ifc_profiles", &doc.IFCProfiles},
		{"eir", &doc.EIR},
		{"roaming_rules", &doc.RoamingRules},
		{"aucs", &doc.AUCs},
		{"subscribers", &doc.Subscribers},
		{"subscriber_routing", &doc.SubscriberRouting},
		{"subscriber_attributes", &doc.SubscriberAttributes},
		{"ims_subscribers", &doc.IMSSubscribers},
		{"sh_repository_data", &doc.ShRepositoryData},
	} {
		if err := db.Find(step.dest).Error; err != nil {
			return nil, fmt.Errorf("%s: %w", step.label, err)
		}
	}
	return doc, nil
}

// applyRestore wipes all provisioning tables and reloads from doc in a single
// database transaction. On PostgreSQL the autoIncrement sequences are reset so
// subsequent inserts via the API continue from the correct value.
func applyRestore(db *gorm.DB, doc *BackupDocument) ([]RestoreTableResult, error) {
	var results []RestoreTableResult

	err := db.Transaction(func(tx *gorm.DB) error {
		sess := tx.Session(&gorm.Session{AllowGlobalUpdate: true})

		// Wipe in reverse FK dependency order.
		type wipeStep struct {
			label string
			model interface{}
		}
		for _, w := range []wipeStep{
			{"subscriber_attributes", &models.SubscriberAttribute{}},
			{"subscriber_routing", &models.SubscriberRouting{}},
			{"sh_repository_data", &models.ShRepositoryData{}},
			{"ims_subscriber", &models.IMSSubscriber{}},
			{"subscriber", &models.Subscriber{}},
			{"auc", &models.AUC{}},
			{"tft", &models.TFT{}},
			{"charging_rule", &models.ChargingRule{}},
			{"eir", &models.EIR{}},
			{"roaming_rules", &models.RoamingRules{}},
			{"apn", &models.APN{}},
			{"ifc_profile", &models.IFCProfile{}},
			{"algorithm_profile", &models.AlgorithmProfile{}},
		} {
			res := sess.Delete(w.model)
			if res.Error != nil {
				return fmt.Errorf("wipe %s: %w", w.label, res.Error)
			}
			results = append(results, RestoreTableResult{Table: w.label, Deleted: res.RowsAffected})
		}

		// Insert in FK-safe order. CreateInBatches preserves explicit IDs.
		type insertStep struct {
			label string
			rows  interface{}
			count int
		}
		for _, step := range []insertStep{
			{"algorithm_profile", &doc.AlgorithmProfiles, len(doc.AlgorithmProfiles)},
			{"ifc_profile", &doc.IFCProfiles, len(doc.IFCProfiles)},
			{"apn", &doc.APNs, len(doc.APNs)},
			{"charging_rule", &doc.ChargingRules, len(doc.ChargingRules)},
			{"tft", &doc.TFTs, len(doc.TFTs)},
			{"eir", &doc.EIR, len(doc.EIR)},
			{"roaming_rules", &doc.RoamingRules, len(doc.RoamingRules)},
			{"auc", &doc.AUCs, len(doc.AUCs)},
			{"subscriber", &doc.Subscribers, len(doc.Subscribers)},
			{"subscriber_routing", &doc.SubscriberRouting, len(doc.SubscriberRouting)},
			{"subscriber_attributes", &doc.SubscriberAttributes, len(doc.SubscriberAttributes)},
			{"ims_subscriber", &doc.IMSSubscribers, len(doc.IMSSubscribers)},
			{"sh_repository_data", &doc.ShRepositoryData, len(doc.ShRepositoryData)},
		} {
			if step.count > 0 {
				if err := tx.CreateInBatches(step.rows, 500).Error; err != nil {
					return fmt.Errorf("insert %s: %w", step.label, err)
				}
			}
			for i := range results {
				if results[i].Table == step.label {
					results[i].Inserted = step.count
					break
				}
			}
		}

		// PostgreSQL only: reset sequences so post-restore API inserts don't
		// collide with the restored primary key values.
		if tx.Dialector.Name() == "postgres" {
			for _, st := range []struct{ table, col string }{
				{"algorithm_profile", "algorithm_profile_id"},
				{"apn", "apn_id"},
				{"charging_rule", "charging_rule_id"},
				{"tft", "tft_id"},
				{"ifc_profile", "ifc_profile_id"},
				{"eir", "eir_id"},
				{"roaming_rules", "roaming_rule_id"},
				{"auc", "auc_id"},
				{"subscriber", "subscriber_id"},
				{"subscriber_routing", "subscriber_routing_id"},
				{"subscriber_attributes", "subscriber_attributes_id"},
				{"ims_subscriber", "ims_subscriber_id"},
				{"sh_repository_data", "sh_repository_data_id"},
			} {
				sql := fmt.Sprintf(
					`SELECT setval(pg_get_serial_sequence('%s','%s'), COALESCE((SELECT MAX(%s) FROM %s), 1))`,
					st.table, st.col, st.col, st.table,
				)
				if err := tx.Exec(sql).Error; err != nil {
					return fmt.Errorf("seq reset %s.%s: %w", st.table, st.col, err)
				}
			}
		}

		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}
