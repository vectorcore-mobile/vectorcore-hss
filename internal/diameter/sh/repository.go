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
	"strconv"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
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

// pullRepositoryData answers an Sh-Pull for RepositoryData once steps 1-3 of
// TS 29.328 §6.1.1.1 have passed; this is step 5, "include the data
// pertinent to the requested Data Reference in the User-Data AVP" with
// DIAMETER_SUCCESS. The data belongs to the IMS subscriber, so every public
// identity of it reaches the same data (models.ShRepositoryData).
func (h *Handlers) pullRepositoryData(ctx context.Context, msg *diam.Message, sessionID datatype.UTF8String,
	sub *models.IMSSubscriber, identity, serviceIndication string) (*diam.Message, error) {
	if h.repoData == nil {
		h.log.Error("sh: UDR RepositoryData but the store keeps no repository data")
		return avputil.ConstructBaseFailureAnswer(msg, sessionID, h.originHost, h.originRealm, diam.UnableToComply), nil
	}
	row, err := h.repoData.GetShRepositoryData(ctx, sub.IMSSubscriberID, serviceIndication)
	if err == repository.ErrNotFound {
		// Step 5: "If both the AS and the HSS have determined via mutual
		// feature evaluation to not support the Notif-Eff feature and in the
		// case that requested data is not available to the HSS, the HSS shall
		// not include the User-Data AVP"; "Result-Code DIAMETER_SUCCESS is
		// used also if the requested data does not exist in the HSS".
		h.log.Debug("sh: UDR RepositoryData not stored",
			zap.String("identity", identity), zap.String("service_indication", serviceIndication))
		return avputil.ConstructSuccessAnswer(msg, sessionID, h.originHost, h.originRealm, AppIDSh), nil
	}
	if err != nil {
		// "If the HSS cannot fulfil the received request ... e.g. due to a
		// database error ..., it shall ... set Result-Code to
		// DIAMETER_UNABLE_TO_COMPLY" (§6.1.1.1).
		h.log.Error("sh: UDR RepositoryData read failed", zap.String("identity", identity), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, sessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	h.log.Debug("sh: UDR RepositoryData",
		zap.String("identity", identity), zap.String("service_indication", serviceIndication),
		zap.Int("sequence_number", row.SequenceNumber))
	ans := avputil.ConstructSuccessAnswer(msg, sessionID, h.originHost, h.originRealm, AppIDSh)
	ans.NewAVP(avpUserData, avp.Mbit|avp.Vbit, Vendor3GPP,
		datatype.OctetString(repositoryDataXML(row.ServiceIndication, row.SequenceNumber, &row.ServiceData)))
	return ans, nil
}

// repositoryDataXML is the Sh-Data document of one repository data instance,
// per ShDataType_Rel17.xsd (TS 29.328 Annex D): element Sh-Data (tSh-Data,
// no target namespace) with one RepositoryData (tTransparentData):
// ServiceIndication, SequenceNumber, ServiceData. ServiceData (tServiceData,
// xs:any) holds the stored content as the AS sent it; serviceData nil leaves
// it out, the form of removed or empty repository data (§6.1.4.1 "Removed
// repository data shall be indicated with RepositoryData element that does
// not contain ServiceData element"; §6.1.1.1 step 5).
func repositoryDataXML(serviceIndication string, sequenceNumber int, serviceData *string) string {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><Sh-Data>`)
	writeRepositoryData(&b, serviceIndication, sequenceNumber, serviceData)
	b.WriteString(`</Sh-Data>`)
	return b.String()
}

// writeRepositoryData writes one RepositoryData element.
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
