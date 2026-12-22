// Contains code added by itskimffs (2026-11) in itskimffs/vectorcore-hss,
// see NOTICE: Sh repository data.
// This file is part of vectorcore-hss, licensed under the Apache License,
// Version 2.0 (see LICENSE).

package sh

// Sh repository data (transparent data, TS 29.328 §7.6.1), Data-Reference
// RepositoryData (0). Based on itskimffs/vectorcore-hss commit 1d61c77.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"strconv"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// asAuthorized is the AS Permissions List of TS 29.328 §6.2, kept by realm:
// an Application Server whose Origin-Realm is the HSS's own OriginRealm or
// is listed in hss.ShAuthorizedRealms has every permission (Sh-Pull,
// Sh-Update, Sh-Subs-Notif) on every Data-Reference the HSS serves; any
// other has none. §6.2 identifies permissions "by AS identity and Data
// Reference"; keeping them per realm, for all Data References, is our choice
// (operator, Q74 revised): an Origin-Host is as self-declared as an
// Origin-Realm, and trust rests on which peers can reach the HSS. Realms are
// compared case-insensitively, a trailing dot ignored (as SLh).
func (h *Handlers) asAuthorized(msg *diam.Message) bool {
	return h.realmAuthorized(originRealmOf(msg))
}

// realmAuthorized is the realm check of asAuthorized.
func (h *Handlers) realmAuthorized(originRealm string) bool {
	realm := normalizeRealm(originRealm)
	if realm == "" {
		return false
	}
	if realm == normalizeRealm(h.originRealm) {
		return true
	}
	for _, allowed := range h.authorizedRealms {
		if realm == normalizeRealm(allowed) {
			return true
		}
	}
	return false
}

func normalizeRealm(realm string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(realm)), ".")
}

func originRealmOf(msg *diam.Message) string {
	if a, err := msg.FindAVP(avp.OriginRealm, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.DiameterIdentity); ok {
			return string(v)
		}
	}
	return ""
}

// repositoryDataElements returns the RepositoryData elements of one
// subscriber for the requested Service-Indications (Sh-Pull, TS 29.328
// §6.1.1.1 step 5), and whether any of them is stored. Data that is not
// stored is written as "Empty repository data ... the RepositoryData element
// that contains a Service Indication and a Sequence Number but does not
// contain a ServiceData element", with Sequence Number 0 (operator, Q110b:
// the clause gives no value). Without Notif-Eff there is one
// Service-Indication, and nothing stored means no User-Data ("Result-Code
// DIAMETER_SUCCESS is used also if the requested data does not exist in the
// HSS"; the caller decides). Each row is read in one statement (step 4: "The
// HSS shall ensure that the data returned is not corrupted by this
// conflict"). A read error is "e.g. due to a database error ... set
// Result-Code to DIAMETER_UNABLE_TO_COMPLY" (§6.1.1.1). The data belongs to
// the IMS subscriber, so every public identity of it reaches the same data
// (models.ShRepositoryData).
func (h *Handlers) repositoryDataElements(ctx context.Context, sub *models.IMSSubscriber, identity string,
	serviceIndications []string) (string, bool, error) {
	if h.repoData == nil {
		h.log.Error("sh: UDR RepositoryData but the store keeps no repository data")
		return "", false, errNoRepositoryStore
	}
	var b bytes.Buffer
	found := false
	for _, si := range serviceIndications {
		row, err := h.repoData.GetShRepositoryData(ctx, sub.IMSSubscriberID, si)
		if err == repository.ErrNotFound {
			h.log.Debug("sh: UDR RepositoryData not stored",
				zap.String("identity", identity), zap.String("service_indication", si))
			writeRepositoryData(&b, si, 0, nil)
			continue
		}
		if err != nil {
			h.log.Error("sh: UDR RepositoryData read failed", zap.String("identity", identity), zap.Error(err))
			return "", false, err
		}
		h.log.Debug("sh: UDR RepositoryData",
			zap.String("identity", identity), zap.String("service_indication", si),
			zap.Int("sequence_number", row.SequenceNumber))
		writeRepositoryData(&b, row.ServiceIndication, row.SequenceNumber, &row.ServiceData)
		found = true
	}
	return b.String(), found, nil
}

// errNoRepositoryStore: the store given to the handlers keeps no repository
// data.
var errNoRepositoryStore = errors.New("sh: the store keeps no repository data")

// writeRepositoryData writes one RepositoryData element (tTransparentData,
// ShDataType_Rel17.xsd, TS 29.328 Annex D): ServiceIndication,
// SequenceNumber, ServiceData. ServiceData (tServiceData, xs:any) holds the
// stored content as the AS sent it; serviceData nil leaves it out, the form
// of removed or empty repository data (§6.1.4.1 "Removed repository data
// shall be indicated with RepositoryData element that does not contain
// ServiceData element"; §6.1.1.1 step 5).
func writeRepositoryData(b *bytes.Buffer, serviceIndication string, sequenceNumber int, serviceData *string) {
	b.WriteString(`<RepositoryData><ServiceIndication>`)
	_ = xml.EscapeText(b, []byte(serviceIndication))
	b.WriteString(`</ServiceIndication><SequenceNumber>`)
	b.WriteString(strconv.Itoa(sequenceNumber))
	b.WriteString(`</SequenceNumber>`)
	if serviceData != nil {
		b.WriteString(`<ServiceData>`)
		b.WriteString(*serviceData)
		b.WriteString(`</ServiceData>`)
	}
	b.WriteString(`</RepositoryData>`)
}
