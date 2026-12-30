package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

type IMSSubscriberListInput struct {
	Search string `query:"search" doc:"Case-insensitive substring search on MSISDN, IMSI, or the linked HSS subscriber's Alias" default:""`
	Limit  int    `query:"limit"  doc:"Max rows; 0 = no limit"                              default:"0"  minimum:"0"`
	Offset int    `query:"offset" doc:"Rows to skip"                                        default:"0"  minimum:"0"`
}

// IMSSubscriberWithAlias adds the Alias of the linked HSS subscriber (matched
// by IMSI) to an IMS subscriber row. Alias itself lives on models.Subscriber,
// not models.IMSSubscriber — there is no guaranteed HSS subscriber for a
// given IMS subscriber, so this is a best-effort lookup, not a real join key.
type IMSSubscriberWithAlias struct {
	models.IMSSubscriber
	Alias *string `json:"alias,omitempty"`
}
type IMSSubscriberListBody struct {
	Total int64                    `json:"total"`
	Items []IMSSubscriberWithAlias `json:"items"`
}
type IMSSubscriberListOutput struct{ Body IMSSubscriberListBody }
type IMSSubscriberOutput struct{ Body *models.IMSSubscriber }
type IMSSubscriberIDInput struct {
	ID int `path:"id"`
}
type IMSSubscriberIMSIInput struct {
	IMSI string `path:"imsi"`
}
type IMSSubscriberCreateInput struct{ Body *models.IMSSubscriber }
type IMSSubscriberUpdateInput struct {
	ID   int `path:"id"`
	Body *models.IMSSubscriber
}

func registerIMSSubscriberRoutes(s *Server, api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "list-ims-subscriber", Method: http.MethodGet, Path: "/ims_subscriber", Summary: "List IMS Subscribers", Tags: []string{"IMS Subscriber"}}, s.listIMSSubscribers)
	huma.Register(api, huma.Operation{OperationID: "create-ims-subscriber", Method: http.MethodPost, Path: "/ims_subscriber", Summary: "Create IMS Subscriber", Tags: []string{"IMS Subscriber"}, DefaultStatus: http.StatusCreated}, s.createIMSSubscriber)
	huma.Register(api, huma.Operation{OperationID: "get-ims-subscriber", Method: http.MethodGet, Path: "/ims_subscriber/{id}", Summary: "Get IMS Subscriber", Tags: []string{"IMS Subscriber"}}, s.getIMSSubscriber)
	huma.Register(api, huma.Operation{OperationID: "get-ims-subscriber-by-imsi", Method: http.MethodGet, Path: "/ims_subscriber/imsi/{imsi}", Summary: "Get IMS Subscriber by IMSI", Tags: []string{"IMS Subscriber"}}, s.getIMSSubscriberByIMSI)
	huma.Register(api, huma.Operation{OperationID: "update-ims-subscriber", Method: http.MethodPut, Path: "/ims_subscriber/{id}", Summary: "Update IMS Subscriber", Tags: []string{"IMS Subscriber"}}, s.updateIMSSubscriber)
	huma.Register(api, huma.Operation{
		OperationID: "deregister-ims-subscriber",
		Method:      http.MethodPost,
		Path:        "/ims_subscriber/deregister/{msisdn}",
		Summary:     "De-register IMS Subscriber (Cx RTR)",
		Description: "Network initiated de-registration by the HSS (TS 29.228 §6.1.3). " +
			"reason=server_change (default): the HSS sets Not Registered and clears the S-CSCF name, then sends RTR SERVER_CHANGE; the S-CSCF de-registers the user and asks it to register again. " +
			"reason=remove_scscf: only for an Unregistered subscriber; RTR REMOVE_S-CSCF, then the HSS sets Not Registered and clears the S-CSCF name, except for identities the S-CSCF reports as emergency registered. " +
			"The RTR is sent in the background; its result is logged.",
		Tags: []string{"IMS Subscriber"},
	}, s.deregisterIMSSubscriber)
	huma.Register(api, huma.Operation{OperationID: "delete-ims-subscriber", Method: http.MethodDelete, Path: "/ims_subscriber/{id}", Summary: "Delete IMS Subscriber", Tags: []string{"IMS Subscriber"}}, s.deleteIMSSubscriber)
}

func (s *Server) listIMSSubscribers(ctx context.Context, input *IMSSubscriberListInput) (*IMSSubscriberListOutput, error) {
	q := s.db.WithContext(ctx).Model(&models.IMSSubscriber{})
	if input.Search != "" {
		like := "%" + strings.ToLower(input.Search) + "%"
		q = q.Where(
			"LOWER(msisdn) LIKE ? OR LOWER(imsi) LIKE ? OR imsi IN (?)",
			like, like,
			s.db.WithContext(ctx).Model(&models.Subscriber{}).Select("imsi").Where("imsi IS NOT NULL AND LOWER(alias) LIKE ?", like),
		)
	}
	var total int64
	if err := q.Count(&total).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	if input.Limit > 0 {
		q = q.Limit(input.Limit).Offset(input.Offset)
	}
	var items []models.IMSSubscriber
	if err := q.Find(&items).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	if items == nil {
		items = []models.IMSSubscriber{}
	}

	// Alias lives on the HSS subscriber row, not IMS subscriber — resolve it
	// for just the IMSIs on this page rather than joining the main query.
	imsis := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		if it.IMSI != nil && *it.IMSI != "" && !seen[*it.IMSI] {
			seen[*it.IMSI] = true
			imsis = append(imsis, *it.IMSI)
		}
	}
	aliasByIMSI := map[string]*string{}
	if len(imsis) > 0 {
		var subs []models.Subscriber
		if err := s.db.WithContext(ctx).Select("imsi", "alias").Where("imsi IN ?", imsis).Find(&subs).Error; err != nil {
			return nil, huma.Error500InternalServerError("db error", err)
		}
		for _, sub := range subs {
			aliasByIMSI[sub.IMSI] = sub.Alias
		}
	}

	out := make([]IMSSubscriberWithAlias, len(items))
	for i, it := range items {
		out[i] = IMSSubscriberWithAlias{IMSSubscriber: it}
		if it.IMSI != nil {
			out[i].Alias = aliasByIMSI[*it.IMSI]
		}
	}
	return &IMSSubscriberListOutput{Body: IMSSubscriberListBody{Total: total, Items: out}}, nil
}

func (s *Server) createIMSSubscriber(ctx context.Context, input *IMSSubscriberCreateInput) (*IMSSubscriberOutput, error) {
	msisdn, err := normalizeProvisionedMSISDN(input.Body.MSISDN)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error(), err)
	}
	input.Body.MSISDN = msisdn
	if err := normalizeDisplayName(&input.Body.DisplayName); err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error(), err)
	}
	input.Body.LastModified = time.Now().UTC().Format(time.RFC3339)
	if err := s.db.WithContext(ctx).Create(input.Body).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	if s.geored != nil {
		s.geored.PublishOAMPut(geored.EventIMSSubPut, input.Body)
	}
	return &IMSSubscriberOutput{Body: input.Body}, nil
}

func (s *Server) getIMSSubscriber(ctx context.Context, input *IMSSubscriberIDInput) (*IMSSubscriberOutput, error) {
	var item models.IMSSubscriber
	if err := s.db.WithContext(ctx).First(&item, input.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("not found", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &IMSSubscriberOutput{Body: &item}, nil
}

func (s *Server) getIMSSubscriberByIMSI(ctx context.Context, input *IMSSubscriberIMSIInput) (*IMSSubscriberOutput, error) {
	var item models.IMSSubscriber
	if err := s.db.WithContext(ctx).Where("imsi = ?", input.IMSI).First(&item).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("not found", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &IMSSubscriberOutput{Body: &item}, nil
}

func (s *Server) updateIMSSubscriber(ctx context.Context, input *IMSSubscriberUpdateInput) (*IMSSubscriberOutput, error) {
	var existing models.IMSSubscriber
	if err := s.db.WithContext(ctx).First(&existing, input.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("not found", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	msisdn, err := normalizeProvisionedMSISDN(input.Body.MSISDN)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error(), err)
	}
	input.Body.MSISDN = msisdn
	if err := normalizeDisplayName(&input.Body.DisplayName); err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error(), err)
	}
	input.Body.LastModified = time.Now().UTC().Format(time.RFC3339)
	input.Body.IMSSubscriberID = input.ID
	keepNetworkState(input.Body, &existing)
	if err := s.db.WithContext(ctx).Save(input.Body).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	if s.geored != nil {
		if existing.MSISDN != input.Body.MSISDN {
			s.geored.PublishOAMRekey(geored.EventIMSSubPut, input.Body, existing.MSISDN)
		} else {
			s.geored.PublishOAMPut(geored.EventIMSSubPut, input.Body)
		}
	}
	s.pushIMSProfileIfChanged(&existing, input.Body)
	s.notifyIMSSubscriberIdentities(ctx, &existing, input.Body)
	return s.getIMSSubscriber(ctx, &IMSSubscriberIDInput{ID: input.ID})
}

func (s *Server) deleteIMSSubscriber(ctx context.Context, input *IMSSubscriberIDInput) (*struct{}, error) {
	var item models.IMSSubscriber
	if err := s.db.WithContext(ctx).First(&item, input.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("not found", err)
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	// Its Sh repository data (TS 29.328 §7.6.1) goes with it. First each
	// subscribed AS gets the removal Sh-Notif per Service-Indication and the
	// subscriptions go (§6.1.4.1, §6.1.2.1 step 6; operator, Q118 c), then
	// the subscriber is deleted. Its Public Identities go with it, so each
	// Sh-Notif also carries DeletedIdentities (§6.1.4.1; Q124 a).
	var repo []models.ShRepositoryData
	if err := s.db.WithContext(ctx).Where("ims_subscriber_id = ?", item.IMSSubscriberID).Find(&repo).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	s.notifyRepositoryDataRemoved(ctx, repo, func(models.ShRepositoryData) bool { return true })
	if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return postgres.DeleteIMSSubscriberTx(tx, &item)
	}); err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	if s.geored != nil {
		s.geored.PublishOAMDel(geored.EventIMSSubDel, item.MSISDN)
	}
	// TS 29.228 §6.1.3.1 PERMANENT_TERMINATION ("an IMS subscription
	// cancellation"). The delete does not wait for, or depend on, the RTA.
	if s.cx != nil {
		s.cx.IMSSubscriberDeleted(item)
	}
	return nil, nil
}

// maxDisplayName is the operator's limit, the length of a CNAM name. The Cx
// schema sets none (TS 29.228 Annex E, tDisplayName: string).
const maxDisplayName = 15

// normalizeDisplayName trims the name, makes a blank one nil and refuses one
// that is too long or not printable ASCII (operator). The S-CSCF copies the
// name into the P-Associated-URI header field (TS 24.229 §5.4.1.2.2F b), so a
// line break must not get into it.
func normalizeDisplayName(name **string) error {
	if *name == nil {
		return nil
	}
	n := strings.Trim(**name, " ")
	if n == "" {
		*name = nil
		return nil
	}
	for _, r := range n {
		if r < 0x20 || r > 0x7e {
			return errors.New("display_name must contain only printable ASCII characters")
		}
	}
	if len(n) > maxDisplayName {
		return fmt.Errorf("display_name must be at most %d characters", maxDisplayName)
	}
	*name = &n
	return nil
}

// keepNetworkState copies the fields the HSS maintains from Cx and Rx
// signalling (S-CSCF assignment and Cx registration state, TS 29.228
// §6.1.2.1; P-CSCF) from the stored row into an update body. An update
// provisions the subscriber; it must not wipe a registration the S-CSCF
// still holds. Ending a registration is the deregistration action (RTR,
// TS 29.228 §6.1.3).
func keepNetworkState(body, stored *models.IMSSubscriber) {
	body.SCSCF, body.SCSCFRealm, body.SCSCFPeer, body.SCSCFTimestamp = stored.SCSCF, stored.SCSCFRealm, stored.SCSCFPeer, stored.SCSCFTimestamp
	body.SCSCFRegState, body.SCSCFPrivateID = stored.SCSCFRegState, stored.SCSCFPrivateID
	body.SCSCFAuthPending = stored.SCSCFAuthPending
	body.SCSCFReassignPending, body.SCSCFRestorationInfo = stored.SCSCFReassignPending, stored.SCSCFRestorationInfo
	body.PCSCF, body.PCSCFRealm, body.PCSCFPeer, body.PCSCFTimestamp = stored.PCSCF, stored.PCSCFRealm, stored.PCSCFPeer, stored.PCSCFTimestamp
	body.PCSCFActiveSession = stored.PCSCFActiveSession
}

// pushIMSProfileIfChanged sends a PPR (TS 29.228 §6.2.2) when an update
// changed the user profile the S-CSCF holds: the iFC profile (service
// profile, implicit set, barring), the MSISDN (the public identities built
// from it) or the display name (Annex B.2.1). Only for a subscriber with an
// S-CSCF name stored. Not when the IMSI changed: §6.2.2 "The
// Push-Profile-Request shall not be used by the HSS to add, delete, or update
// the value of the IMSI", and the profile carries the IMSI (Annex E,
// tIMSSubscriptionExtension).
func (s *Server) pushIMSProfileIfChanged(before, after *models.IMSSubscriber) {
	if s.cx == nil || before.SCSCF == nil || *before.SCSCF == "" {
		return
	}
	eqs := func(a, b *string) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
	eqi := func(a, b *int) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
	if !eqs(before.IMSI, after.IMSI) {
		s.log.Warn("cx: IMSI changed for an assigned IMS subscriber; no PPR (TS 29.228 §6.2.2), de-register to update the S-CSCF",
			zap.String("msisdn", after.MSISDN))
		return
	}
	if eqi(before.IFCProfileID, after.IFCProfileID) && before.MSISDN == after.MSISDN && eqs(before.DisplayName, after.DisplayName) {
		return
	}
	s.cx.IMSProfileChanged(after.MSISDN)
}

// Errors a CxNotifier returns from IMSDeregister.
var (
	ErrCxNotAssigned       = errors.New("no S-CSCF assigned")
	ErrCxNoAssignment      = errors.New("S-CSCF assignment incomplete (no Origin-Host, Origin-Realm or Private Identity stored from the SAR); it is stored at the next registration")
	ErrCxNotUnregistered   = errors.New("remove_scscf applies only to an unregistered subscriber (TS 29.228 §6.1.3.1)")
	ErrCxSubscriberUnknown = errors.New("IMS subscriber not found")
)

// Reason-Code values (TS 29.229 §6.3.17) offered by the deregister action.
const (
	cxReasonServerChange = 2
	cxReasonRemoveSCSCF  = 3
)

type IMSDeregisterInput struct {
	MSISDN string `path:"msisdn" doc:"IMS subscriber MSISDN"`
	Reason string `query:"reason" enum:"server_change,remove_scscf" default:"server_change" doc:"Deregistration-Reason Reason-Code"`
}

type IMSDeregisterOutput struct {
	Body struct {
		MSISDN  string `json:"msisdn"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
	}
}

func (s *Server) deregisterIMSSubscriber(ctx context.Context, input *IMSDeregisterInput) (*IMSDeregisterOutput, error) {
	if s.cx == nil {
		return nil, huma.Error503ServiceUnavailable("Cx not available: Diameter layer not wired")
	}
	reason := input.Reason
	if reason == "" {
		reason = "server_change"
	}
	code := cxReasonServerChange
	if reason == "remove_scscf" {
		code = cxReasonRemoveSCSCF
	}
	msisdn, err := normalizeProvisionedMSISDN(input.MSISDN)
	if err != nil {
		return nil, huma.Error422UnprocessableEntity(err.Error(), err)
	}
	if err := s.cx.IMSDeregister(ctx, msisdn, code); err != nil {
		switch {
		case errors.Is(err, ErrCxSubscriberUnknown):
			return nil, huma.Error404NotFound(err.Error())
		case errors.Is(err, ErrCxNotAssigned), errors.Is(err, ErrCxNoAssignment), errors.Is(err, ErrCxNotUnregistered):
			return nil, huma.Error409Conflict(err.Error())
		}
		return nil, huma.Error500InternalServerError("deregistration failed", err)
	}
	out := &IMSDeregisterOutput{}
	out.Body.MSISDN, out.Body.Reason = msisdn, reason
	out.Body.Message = "RTR sent in the background; see the log for the RTA"
	return out, nil
}
