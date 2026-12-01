package avputil

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// WildcardAPN is the wildcard APN Network Identifier (TS 23.003 §9.2).
const WildcardAPN = "*"

// How a PDN GW identity update was matched to the subscription
// (ResolvePGWIdentityAPN).
const (
	APNMatchSubscribed        = "subscribed"
	APNMatchWildcard          = "wildcard"
	APNMatchContextIdentifier = "context_identifier"
)

// APNLookup is the repository method that loads one APN.
type APNLookup func(ctx context.Context, apnID int) (*models.APN, error)

// ResolvePGWIdentityAPN returns the APN a PDN GW identity update (S6a NOR,
// TS 29.272 §5.2.5.1.3; SWx SAR PGW_UPDATE, TS 29.273 §8.1.2.2.2.2) applies
// to, and how it was matched. order is the subscriber's APN ids in
// APN-Configuration order, so Context-Identifier N is order[N-1].
//
//   - Service-Selection naming a subscribed APN: that APN.
//   - Service-Selection naming an unsubscribed APN while the wildcard APN is
//     subscribed: the requested APN itself.
//   - No Service-Selection: the non-wildcard APN with that Context-Identifier.
//
// Otherwise apn is "" and how gives the reason, and the caller answers
// DIAMETER_UNABLE_TO_COMPLY. err is a repository failure.
func ResolvePGWIdentityAPN(ctx context.Context, getAPN APNLookup, order []string, serviceSelection string, contextIdentifier uint32) (apn, how string, err error) {
	type entry struct {
		cid  uint32
		name string
	}
	var subscribed []entry
	for i, idStr := range order {
		id, err := strconv.Atoi(strings.TrimSpace(idStr))
		if err != nil || id <= 0 {
			continue
		}
		a, err := getAPN(ctx, id)
		if errors.Is(err, repository.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", "", err
		}
		subscribed = append(subscribed, entry{cid: uint32(i + 1), name: strings.TrimSpace(a.APN)})
	}

	if req := strings.TrimSpace(serviceSelection); req != "" {
		key := models.PGWIdentityAPNKey(req)
		wildcard := false
		for _, e := range subscribed {
			if models.PGWIdentityAPNKey(e.name) == key {
				return req, APNMatchSubscribed, nil
			}
			wildcard = wildcard || e.name == WildcardAPN
		}
		if wildcard {
			return req, APNMatchWildcard, nil
		}
		return "", "apn_not_subscribed", nil
	}

	if contextIdentifier != 0 {
		for _, e := range subscribed {
			if e.cid == contextIdentifier && e.name != WildcardAPN {
				return e.name, APNMatchContextIdentifier, nil
			}
		}
		return "", "context_identifier_unknown", nil
	}
	return "", "no_apn_in_request", nil
}
