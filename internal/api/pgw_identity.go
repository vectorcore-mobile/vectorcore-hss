package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// PGWIdentityView is a stored PDN GW identity with the subscriber's IMSI.
type PGWIdentityView struct {
	IMSI               string `json:"imsi"`
	models.PGWIdentity `gorm:"embedded"`
}

type PGWIdentityListOutput struct{ Body []PGWIdentityView }
type PGWIdentityIMSIInput struct {
	IMSI string `path:"imsi" doc:"Subscriber IMSI"`
}
type PGWIdentityDeleteInput struct {
	IMSI string `path:"imsi" doc:"Subscriber IMSI"`
	APN  string `path:"apn" doc:"APN; matched case-insensitively, operator identifier (.mncXXX.mccYYY.gprs) ignored"`
}

func registerPGWIdentityRoutes(s *Server, api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "list-pgw-identity", Method: http.MethodGet, Path: "/oam/pgw_identity",
		Summary:     "List stored PDN GW identities",
		Description: "Dynamically allocated PDN GW per subscriber and APN, learned from SWx SAR PGW_UPDATE or S6a NOR and returned as MIP6-Agent-Info in S6a ULA/IDR and SWx Non-3GPP-User-Data.",
		Tags:        []string{"OAM"}}, s.listPGWIdentities)
	huma.Register(api, huma.Operation{OperationID: "get-pgw-identity-by-imsi", Method: http.MethodGet, Path: "/oam/pgw_identity/imsi/{imsi}",
		Summary: "List stored PDN GW identities for a subscriber", Tags: []string{"OAM"}}, s.getPGWIdentitiesByIMSI)
	huma.Register(api, huma.Operation{OperationID: "delete-pgw-identity", Method: http.MethodDelete, Path: "/oam/pgw_identity/imsi/{imsi}/apn/{apn}",
		Summary:     "Delete a stored PDN GW identity",
		Description: "Removes the PDN GW identity for one APN and pushes the updated subscription to the serving MME (IDR) and 3GPP AAA Server (PPR).",
		Tags:        []string{"OAM"}, DefaultStatus: http.StatusNoContent}, s.deletePGWIdentity)
}

func (s *Server) pgwIdentityQuery(ctx context.Context) *gorm.DB {
	return s.db.WithContext(ctx).
		Table("pgw_identity").
		Select("pgw_identity.*, subscriber.imsi AS imsi").
		Joins("JOIN subscriber ON subscriber.subscriber_id = pgw_identity.subscriber_id").
		Order("subscriber.imsi, pgw_identity.apn")
}

func (s *Server) listPGWIdentities(ctx context.Context, _ *struct{}) (*PGWIdentityListOutput, error) {
	items := []PGWIdentityView{}
	if err := s.pgwIdentityQuery(ctx).Scan(&items).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &PGWIdentityListOutput{Body: items}, nil
}

func (s *Server) getPGWIdentitiesByIMSI(ctx context.Context, input *PGWIdentityIMSIInput) (*PGWIdentityListOutput, error) {
	if _, err := s.subscriberByIMSI(ctx, input.IMSI); err != nil {
		return nil, err
	}
	items := []PGWIdentityView{}
	if err := s.pgwIdentityQuery(ctx).Where("subscriber.imsi = ?", input.IMSI).Scan(&items).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &PGWIdentityListOutput{Body: items}, nil
}

func (s *Server) deletePGWIdentity(ctx context.Context, input *PGWIdentityDeleteInput) (*struct{}, error) {
	sub, err := s.subscriberByIMSI(ctx, input.IMSI)
	if err != nil {
		return nil, err
	}
	var rec models.PGWIdentity
	if err := s.db.WithContext(ctx).
		Where("subscriber_id = ? AND apn = ?", sub.SubscriberID, models.PGWIdentityAPNKey(input.APN)).
		First(&rec).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("no PGW identity stored for this APN", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	// Delete the loaded record so the audit log captures its before-state.
	if err := s.db.WithContext(ctx).Delete(&rec).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	s.log.Info("api: PGW identity deleted", zap.String("imsi", input.IMSI), zap.String("apn", rec.APN))
	if s.geored != nil {
		s.geored.PublishPGWIdentityDel(input.IMSI, rec.APN)
	}

	// The MME and AAA hold copies; push the updated subscription to both.
	imsi := input.IMSI
	if s.idr != nil {
		go func() {
			if err := s.idr.SendIDRByIMSI(context.Background(), imsi); err != nil {
				s.log.Warn("api: IDR after PGW identity delete failed", zap.String("imsi", imsi), zap.Error(err))
			}
		}()
	}
	if s.ppr != nil {
		go func() {
			if err := s.ppr.SendPPRByIMSI(context.Background(), imsi); err != nil {
				s.log.Warn("api: PPR after PGW identity delete failed", zap.String("imsi", imsi), zap.Error(err))
			}
		}()
	}
	return nil, nil
}

func (s *Server) subscriberByIMSI(ctx context.Context, imsi string) (*models.Subscriber, error) {
	var sub models.Subscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", imsi).First(&sub).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("subscriber not found", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &sub, nil
}
