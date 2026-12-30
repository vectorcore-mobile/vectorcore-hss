// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data in the API and web UI.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package sh

// Repository data changed in the HSS itself (API and web UI). TS 29.364 §5:
// "Some Service Data is configured by the service provider e.g. from its
// OSS, either directly into the HSS or via an AS that will store these
// Service Data in the HSS"; §8.1: "HSS and AS shall use Sequence Number
// information to ensure data synchronization". No clause of TS 29.328 covers
// such a change, so it behaves as an Sh-Update from another entity
// (operator, Q116 a): the HSS assigns the Sequence Number by the rules of
// TS 29.328 §6.1.2.1 step 6 and sends the Sh-Notif to every subscribed AS.
// Based on itskimffs/vectorcore-hss commit 4b7b608, where the operator set
// any Sequence-Number.

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// ErrRepositoryDataNotFound: removal of repository data that is not stored.
var ErrRepositoryDataNotFound = errors.New("no repository data for this Service-Indication")

// RepositoryDataStaleError: the stored data is no longer the one the change
// was made against (the expected Sequence Number does not hold). Current is
// the stored data, nil when there is none.
type RepositoryDataStaleError struct{ Current *models.ShRepositoryData }

func (e *RepositoryDataStaleError) Error() string {
	if e.Current == nil {
		return "the repository data does not exist (any more)"
	}
	return fmt.Sprintf("the repository data has changed: its sequence number is now %d", e.Current.SequenceNumber)
}

// RepositoryDataInvalidError: ServiceIndication or ServiceData refused, by the
// checks a PUR gets (5100 / 5008 there, Q93, Q94).
type RepositoryDataInvalidError struct{ Reason string }

func (e *RepositoryDataInvalidError) Error() string { return e.Reason }

// nextSequenceNumber is the Sequence Number an Sh-Update must carry after n:
// TS 29.328 §6.1.2.1 step 6, "(Sequence_Number_in_Sh_Update - 1) is equal to
// (Sequence_Number_In_HSS modulo 65535)", so 65535 is followed by 1.
func nextSequenceNumber(n int) int { return n%65535 + 1 }

// ChangeRepositoryData creates, changes (serviceData set) or removes
// (serviceData nil) the repository data of an IMS subscriber for one
// Service-Indication. expected is the Sequence Number the change was made
// against, -1 for "not stored yet"; otherwise *RepositoryDataStaleError.
// Create stores Sequence Number 0, a change or removal the next one
// (nextSequenceNumber). An update in progress (a PUR) is
// repository.ErrUpdateInProgress (§6.1.2.1 step 5, through the same store
// lock as a PUR). It returns the stored data, nil after a removal, and sends
// the Sh-Notif; the caller checks that the IMS subscriber exists.
func (h *Handlers) ChangeRepositoryData(ctx context.Context, imsSubscriberID int, msisdn, serviceIndication string,
	expected int, serviceData *string) (*models.ShRepositoryData, error) {
	if h.repoData == nil {
		return nil, errors.New("the store keeps no Sh repository data")
	}
	if serviceIndication == "" {
		return nil, &RepositoryDataInvalidError{"service_indication must not be empty"}
	}
	if serviceData != nil {
		// The checks a PUR's User-Data gets (parseRepositoryUpdate: one
		// well-formed element, standalone, no text around it), on the same
		// document an AS would send.
		var b bytes.Buffer
		b.WriteString(`<Sh-Data>`)
		writeRepositoryData(&b, serviceIndication, 0, serviceData)
		b.WriteString(`</Sh-Data>`)
		if _, err := parseRepositoryUpdate(b.Bytes()); err != nil {
			h.log.Debug("sh: repository data from the API refused", zap.Error(err))
			// The parser's wording is about a PUR's User-Data; the caller
			// gets the rule instead.
			return nil, &RepositoryDataInvalidError{"service_data must be exactly one well-formed XML element, " +
				"with the namespace prefixes it uses declared inside it and no XML declaration"}
		}
		if len(*serviceData) > models.MaxShServiceData {
			return nil, &RepositoryDataInvalidError{fmt.Sprintf("service_data is larger than %d bytes", models.MaxShServiceData)}
		}
	}

	var out *models.ShRepositoryData
	seq := 0
	at := h.now().UTC()
	err := h.repoData.UpdateShRepositoryData(ctx, imsSubscriberID, serviceIndication,
		func(cur *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			switch {
			case cur == nil && expected != -1, cur != nil && cur.SequenceNumber != expected:
				var c *models.ShRepositoryData
				if cur != nil {
					cc := *cur
					c = &cc
				}
				return repository.ShRepositoryDataDecision{}, &RepositoryDataStaleError{Current: c}
			case cur == nil && serviceData == nil:
				return repository.ShRepositoryDataDecision{}, ErrRepositoryDataNotFound
			case cur != nil:
				seq = nextSequenceNumber(cur.SequenceNumber)
			}
			if serviceData == nil {
				return repository.ShRepositoryDataDecision{Remove: true}, nil
			}
			out = &models.ShRepositoryData{IMSSubscriberID: imsSubscriberID, ServiceIndication: serviceIndication,
				SequenceNumber: seq, ServiceData: *serviceData, LastModified: at}
			return repository.ShRepositoryDataDecision{Store: out}, nil
		})
	if err != nil {
		return nil, err
	}
	h.log.Info("sh: repository data changed in the HSS", zap.Int("ims_subscriber_id", imsSubscriberID),
		zap.String("service_indication", serviceIndication), zap.Int("sequence_number", seq),
		zap.Bool("removed", serviceData == nil))
	// TS 29.328 §6.1.4: every subscribed AS is told; no AS made the change.
	// A removal carries the Sequence Number of the removal (as D3) and then
	// deletes the subscriptions (§6.1.2.1 step 6).
	h.notifyRepositoryData(ctx, imsSubscriberID, serviceIndication, seq, serviceData, nil, false)
	// SH-5: replicate the change; the peer sends no Sh-Notif for it (Q111).
	h.pub.PublishShRepositoryData(geored.PayloadShRepositoryData{MSISDN: msisdn,
		ServiceIndication: serviceIndication, SequenceNumber: seq, ServiceData: serviceData, LastModified: at})
	if out == nil {
		return nil, nil
	}
	row, err := h.repoData.GetShRepositoryData(ctx, imsSubscriberID, serviceIndication)
	if err != nil {
		return out, nil
	}
	return row, nil
}
