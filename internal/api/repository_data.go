// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data in the API and web UI.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package api

// Sh repository data (TS 29.328 §7.6.1) in the API: list, set and remove the
// transparent data Application Servers keep in the HSS. TS 29.364 §5: service
// data may be "configured by the service provider e.g. from its OSS, either
// directly into the HSS or via an AS"; §8.1: "HSS and AS shall use Sequence
// Number information to ensure data synchronization". A change here behaves
// as an Sh-Update from another entity (operator, Q116 a): the HSS assigns the
// Sequence Number (0 on create, the next one on change or removal) and sends
// the Sh-Notif to the subscribed ASs. The request names the Sequence Number
// it was made against; 409 when the data changed since (Q116 a), or while an
// Sh-Update is in progress (Q117 a), with different messages.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// ShRepositoryChanger changes repository data through the Sh application,
// which assigns the Sequence Number, takes the same lock as an Sh-Update and
// sends the Sh-Notif (diameter/sh Handlers.ChangeRepositoryData, behind an
// adapter that maps its errors to the Err... below).
type ShRepositoryChanger interface {
	// ChangeRepositoryData stores serviceData (nil removes) made against
	// Sequence Number expected (-1: not stored yet).
	ChangeRepositoryData(ctx context.Context, imsSubscriberID int, msisdn, serviceIndication string,
		expected int, serviceData *string) (*models.ShRepositoryData, error)
	// NotifyRepositoryDataRemoved sends the removal Sh-Notif for data the
	// HSS removes otherwise (subscriber deleted, restore) and deletes the
	// subscriptions to it. identitiesDeleted: the subscriber is gone too, so
	// the Sh-Notif also carries DeletedIdentities.
	NotifyRepositoryDataRemoved(ctx context.Context, imsSubscriberID int, serviceIndication string, storedSequenceNumber int, identitiesDeleted bool)
	// NotifyRepositoryDataRestored sends the Sh-Notif with the restored
	// content and Sequence Number for data a restore kept but changed.
	NotifyRepositoryDataRestored(ctx context.Context, imsSubscriberID int, serviceIndication string, sequenceNumber int, serviceData string)
	// NotifyPublicIdentitiesRemoved tells the ASs subscribed with a Public
	// Identity that the change from before to after removes
	// (DeletedIdentities), and deletes those subscriptions; replicate: on
	// the GeoRed peers too.
	NotifyPublicIdentitiesRemoved(ctx context.Context, before, after *models.IMSSubscriber, beforeIFC, afterIFC *models.IFCProfile, replicate bool)
}

// Errors an ShRepositoryChanger returns.
var (
	// ErrShUpdateInProgress: an Sh-Update holds the data (Sh 4101).
	ErrShUpdateInProgress = errors.New("update in progress")
	// ErrShRepositoryDataNotFound: removal of data that is not stored.
	ErrShRepositoryDataNotFound = errors.New("no repository data for this Service-Indication")
)

// ShRepositoryDataStaleError: the data is no longer the one the change was
// made against; Current is what is stored now (nil: nothing).
type ShRepositoryDataStaleError struct{ Current *models.ShRepositoryData }

func (e *ShRepositoryDataStaleError) Error() string { return "repository data changed" }

// ShRepositoryDataInvalidError: refused content, as a PUR would be.
type ShRepositoryDataInvalidError struct{ Reason string }

func (e *ShRepositoryDataInvalidError) Error() string { return e.Reason }

// The two 409 details start differently so a client can tell them apart
// (operator, Q117 a).
const (
	conflictStalePrefix      = "changed since read, reload"
	conflictInProgressDetail = "update in progress, retry"
)

type RepositoryDataListOutput struct{ Body []models.ShRepositoryData }

type RepositoryDataPutBody struct {
	ServiceIndication string `json:"service_indication" minLength:"1" doc:"The Service-Indication, such as MMTEL-Services (TS 29.364 §7.2.0)"`
	ServiceData       string `json:"service_data" minLength:"1" doc:"The content of the ServiceData element: one well-formed XML element, namespace prefixes declared inside it, no XML declaration; at most 64 KiB"`
	// ExpectedSequenceNumber is the Sequence Number the change was made
	// against; absent or -1: the data must not be stored yet.
	ExpectedSequenceNumber *int `json:"expected_sequence_number,omitempty" minimum:"-1" maximum:"65535" doc:"The sequence number read before the change; absent or -1 when creating. 409 when the stored data has changed since."`
}

type RepositoryDataPutInput struct {
	ID   int `path:"id"`
	Body RepositoryDataPutBody
}

type RepositoryDataPutOutput struct{ Body *models.ShRepositoryData }

type RepositoryDataDeleteInput struct {
	ID                     int    `path:"id"`
	ServiceIndication      string `query:"service_indication" required:"true" minLength:"1" doc:"The Service-Indication to remove"`
	ExpectedSequenceNumber int    `query:"expected_sequence_number" required:"true" minimum:"0" maximum:"65535" doc:"The sequence number read before the removal; 409 when the stored data has changed since"`
}

func registerRepositoryDataRoutes(s *Server, api huma.API) {
	huma.Register(api, huma.Operation{OperationID: "list-ims-subscriber-repository-data", Method: http.MethodGet,
		Path: "/ims_subscriber/{id}/repository_data", Summary: "List Sh repository data of an IMS Subscriber",
		Description: "The transparent data Application Servers keep in the HSS over Sh (TS 29.328 §7.6.1), one entry per Service-Indication.",
		Tags:        []string{"IMS Subscriber"}}, s.listIMSSubscriberRepositoryData)
	huma.Register(api, huma.Operation{OperationID: "put-ims-subscriber-repository-data", Method: http.MethodPut,
		Path: "/ims_subscriber/{id}/repository_data", Summary: "Create or change Sh repository data of an IMS Subscriber",
		Description: "Creates the data for a Service-Indication (sequence number 0) or changes it (the next sequence number), as an Sh-Update from another entity would (TS 29.364 §5, §8.1). " +
			"Subscribed Application Servers get an Sh-Notif. 409 when the data changed since it was read (\"" + conflictStalePrefix + "\") or while an Sh-Update is in progress (\"" + conflictInProgressDetail + "\").",
		Tags: []string{"IMS Subscriber"}}, s.putIMSSubscriberRepositoryData)
	huma.Register(api, huma.Operation{OperationID: "delete-ims-subscriber-repository-data", Method: http.MethodDelete,
		Path: "/ims_subscriber/{id}/repository_data", Summary: "Remove Sh repository data of an IMS Subscriber",
		Description: "Removes the data for a Service-Indication. Subscribed Application Servers get an Sh-Notif without ServiceData, then their subscriptions to it are deleted (TS 29.328 §6.1.2.1 step 6). 409 as for PUT.",
		Tags:        []string{"IMS Subscriber"}}, s.deleteIMSSubscriberRepositoryData)
}

func (s *Server) imsSubscriber(ctx context.Context, id int) (*models.IMSSubscriber, error) {
	var sub models.IMSSubscriber
	if err := s.db.WithContext(ctx).First(&sub, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, huma.Error404NotFound("IMS subscriber not found")
		}
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &sub, nil
}

func (s *Server) listIMSSubscriberRepositoryData(ctx context.Context, in *IMSSubscriberIDInput) (*RepositoryDataListOutput, error) {
	if _, err := s.imsSubscriber(ctx, in.ID); err != nil {
		return nil, err
	}
	rows := []models.ShRepositoryData{}
	if err := s.db.WithContext(ctx).Where("ims_subscriber_id = ?", in.ID).Order("service_indication").Find(&rows).Error; err != nil {
		return nil, huma.Error500InternalServerError("db error", err)
	}
	return &RepositoryDataListOutput{Body: rows}, nil
}

func (s *Server) putIMSSubscriberRepositoryData(ctx context.Context, in *RepositoryDataPutInput) (*RepositoryDataPutOutput, error) {
	expected := -1
	if in.Body.ExpectedSequenceNumber != nil {
		expected = *in.Body.ExpectedSequenceNumber
	}
	data := in.Body.ServiceData
	row, err := s.changeRepositoryData(ctx, in.ID, in.Body.ServiceIndication, expected, &data)
	if err != nil {
		return nil, err
	}
	return &RepositoryDataPutOutput{Body: row}, nil
}

func (s *Server) deleteIMSSubscriberRepositoryData(ctx context.Context, in *RepositoryDataDeleteInput) (*struct{}, error) {
	if _, err := s.changeRepositoryData(ctx, in.ID, in.ServiceIndication, in.ExpectedSequenceNumber, nil); err != nil {
		return nil, err
	}
	return nil, nil
}

func (s *Server) changeRepositoryData(ctx context.Context, id int, si string, expected int, data *string) (*models.ShRepositoryData, error) {
	if s.shRepo == nil {
		return nil, huma.Error503ServiceUnavailable("Sh is not running")
	}
	sub, err := s.imsSubscriber(ctx, id)
	if err != nil {
		return nil, err
	}
	row, err := s.shRepo.ChangeRepositoryData(ctx, id, sub.MSISDN, si, expected, data)
	var stale *ShRepositoryDataStaleError
	var invalid *ShRepositoryDataInvalidError
	switch {
	case err == nil:
		return row, nil
	case errors.As(err, &stale):
		if stale.Current == nil {
			return nil, huma.Error409Conflict(conflictStalePrefix + ": the repository data is not stored (any more)")
		}
		return nil, huma.Error409Conflict(fmt.Sprintf("%s: the sequence number is now %d", conflictStalePrefix, stale.Current.SequenceNumber))
	case errors.Is(err, ErrShUpdateInProgress):
		return nil, huma.Error409Conflict(conflictInProgressDetail)
	case errors.Is(err, ErrShRepositoryDataNotFound):
		return nil, huma.Error404NotFound(err.Error())
	case errors.As(err, &invalid):
		return nil, huma.Error422UnprocessableEntity(invalid.Reason)
	default:
		return nil, huma.Error500InternalServerError("db error", err)
	}
}

// notifyRepositoryDataRemoved sends the removal Sh-Notif for each row
// (operator, Q118 c: an IMS subscriber deleted, a restore); identitiesDeleted
// says for a row whether its subscriber is gone, so that the Sh-Notif
// carries DeletedIdentities (Q124 a). Without Sh it does nothing.
func (s *Server) notifyRepositoryDataRemoved(ctx context.Context, rows []models.ShRepositoryData, identitiesDeleted func(models.ShRepositoryData) bool) {
	if s.shRepo == nil {
		return
	}
	for _, r := range rows {
		s.shRepo.NotifyRepositoryDataRemoved(ctx, r.IMSSubscriberID, r.ServiceIndication, r.SequenceNumber, identitiesDeleted(r))
	}
}

// notifyRepositoryDataRestored sends the Sh-Notif with the restored data for
// each row a restore kept but changed (operator, Q119 a); without Sh it does
// nothing.
func (s *Server) notifyRepositoryDataRestored(ctx context.Context, rows []models.ShRepositoryData) {
	if s.shRepo == nil {
		return
	}
	for _, r := range rows {
		s.shRepo.NotifyRepositoryDataRestored(ctx, r.IMSSubscriberID, r.ServiceIndication, r.SequenceNumber, r.ServiceData)
	}
}

// ifcProfileOf reads the iFC profile of an IMS subscriber; nil when it has
// none.
func (s *Server) ifcProfileOf(ctx context.Context, sub *models.IMSSubscriber) (*models.IFCProfile, error) {
	if sub.IFCProfileID == nil {
		return nil, nil
	}
	var p models.IFCProfile
	err := s.db.WithContext(ctx).First(&p, *sub.IFCProfileID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// notifyIMSSubscriberIdentities tells the subscribed ASs of the Public
// Identities an update of an IMS subscriber removed (TS 29.328 §6.1.4.1).
// They are built from its MSISDN, its IMSI and its iFC profile
// (ims.CxPublicIdentities).
func (s *Server) notifyIMSSubscriberIdentities(ctx context.Context, before, after *models.IMSSubscriber) {
	if s.shRepo == nil {
		return
	}
	beforeIFC, err := s.ifcProfileOf(ctx, before)
	var afterIFC *models.IFCProfile
	if err == nil {
		afterIFC, err = s.ifcProfileOf(ctx, after)
	}
	if err != nil {
		s.log.Error("sh: no Sh-Notif for removed identities, cannot read the iFC profile",
			zap.String("msisdn", before.MSISDN), zap.Error(err))
		return
	}
	s.shRepo.NotifyPublicIdentitiesRemoved(ctx, before, after, beforeIFC, afterIFC, true)
}

// shSubscribed limits a query of ims_subscriber to those whose Sh data an AS
// is subscribed to.
const shSubscribed = "ims_subscriber_id IN (SELECT ims_subscriber_id FROM sh_subscription)"

// notifyIFCProfileIdentities does the same for an edited iFC profile, for
// every IMS subscriber that uses it.
func (s *Server) notifyIFCProfileIdentities(ctx context.Context, before, after *models.IFCProfile) {
	if s.shRepo == nil {
		return
	}
	var subs []models.IMSSubscriber
	if err := s.db.WithContext(ctx).Where("ifc_profile_id = ?", before.IFCProfileID).Where(shSubscribed).Find(&subs).Error; err != nil {
		s.log.Error("sh: no Sh-Notif for removed identities, cannot read the IMS subscribers",
			zap.Int("ifc_profile_id", before.IFCProfileID), zap.Error(err))
		return
	}
	for i := range subs {
		s.shRepo.NotifyPublicIdentitiesRemoved(ctx, &subs[i], &subs[i], before, after, true)
	}
}

// subscribedIMS is an IMS subscriber whose Sh data an AS is subscribed to,
// with its iFC profile.
type subscribedIMS struct {
	sub models.IMSSubscriber
	ifc *models.IFCProfile
}

// subscribedIMSSubscribers reads them (before a restore).
func (s *Server) subscribedIMSSubscribers(ctx context.Context) ([]subscribedIMS, error) {
	var subs []models.IMSSubscriber
	if err := s.db.WithContext(ctx).Where(shSubscribed).Find(&subs).Error; err != nil {
		return nil, err
	}
	out := make([]subscribedIMS, 0, len(subs))
	for i := range subs {
		ifc, err := s.ifcProfileOf(ctx, &subs[i])
		if err != nil {
			return nil, err
		}
		out = append(out, subscribedIMS{subs[i], ifc})
	}
	return out, nil
}

// notifyRestoredIdentities tells the subscribed ASs of the Public Identities
// a restore removed from IMS subscribers it kept. Subscribers it did not keep
// are done with their repository data (notifyRepositoryDataRemoved). On this
// node only, as the restore itself (operator, Q120).
func (s *Server) notifyRestoredIdentities(ctx context.Context, before []subscribedIMS) error {
	if s.shRepo == nil {
		return nil
	}
	for i := range before {
		b := &before[i]
		var after models.IMSSubscriber
		err := s.db.WithContext(ctx).Where("msisdn = ?", b.sub.MSISDN).First(&after, b.sub.IMSSubscriberID).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		ifc, err := s.ifcProfileOf(ctx, &after)
		if err != nil {
			return err
		}
		s.shRepo.NotifyPublicIdentitiesRemoved(ctx, &b.sub, &after, b.ifc, ifc, false)
	}
	return nil
}
