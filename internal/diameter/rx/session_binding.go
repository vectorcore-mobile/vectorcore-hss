package rx

import (
	"context"
	"net"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// rxBindingStore is the subset of the repository the Rx→Gx session binding
// needs.
type rxBindingStore interface {
	GetServingAPNByUEIP(ctx context.Context, ueIP string) (*models.ServingAPN, error)
	GetServingAPNByUEIPv6Prefix(ctx context.Context, prefix string) (*models.ServingAPN, error)
	GetSubscriberByIMSI(ctx context.Context, imsi string) (*models.Subscriber, error)
	GetSubscriberByMSISDN(ctx context.Context, msisdn string) (*models.Subscriber, error)
}

const (
	rxBindingUEIP   = "ue-ip"
	rxBindingUEIPv6 = "ue-ipv6"
)

// bindRxToGxSession performs session binding for an initial AAR (TS 29.213
// §5.2): the AAR is associated with "one and only one existing IP-CAN
// session", and "This association is done comparing the user IP address
// received via the Rx interface in either the Frame-IP-Address AVP or the
// Framed-Ipv6-Prefix AVP with the Ipv4 address or Ipv6 prefix received via
// the Gx interface." The Subscription-Id identity "may also assist": a UE IP
// match owned by another subscriber is rejected. There is no identity-only
// binding; it could pick the subscriber's internet PDN.
//
// repository.ErrNotFound means binding failed (TS 29.214 §4.4.1:
// IP-CAN_SESSION_NOT_AVAILABLE): no Framed-IP-Address / Framed-Ipv6-Prefix,
// no Gx session with that address, a session of another subscriber, or one
// without the Gx Session-Id or PCEF peer needed to install rules. Any other
// error is a lookup failure.
func bindRxToGxSession(ctx context.Context, store rxBindingStore, identity string, framedIP, framedIPv6Prefix []byte) (*models.ServingAPN, string, error) {
	if len(framedIP) == net.IPv4len {
		rec, err := store.GetServingAPNByUEIP(ctx, net.IP(framedIP).String())
		if err == nil && usableBinding(ctx, store, rec, identity) {
			return rec, rxBindingUEIP, nil
		}
		if err != nil && err != repository.ErrNotFound {
			return nil, "", err
		}
	}
	if key, ok := avputil.IPv6BindingKey(framedIPv6Prefix); ok {
		rec, err := store.GetServingAPNByUEIPv6Prefix(ctx, key)
		if err == nil && usableBinding(ctx, store, rec, identity) {
			return rec, rxBindingUEIPv6, nil
		}
		if err != nil && err != repository.ErrNotFound {
			return nil, "", err
		}
	}
	return nil, "", repository.ErrNotFound
}

func usableBinding(ctx context.Context, store rxBindingStore, rec *models.ServingAPN, identity string) bool {
	return rec.PCRFSessionID != nil && *rec.PCRFSessionID != "" &&
		rec.ServingPGWPeer != nil && *rec.ServingPGWPeer != "" &&
		belongsToIdentity(ctx, store, rec, identity)
}

// belongsToIdentity guards against a stale serving_apn row for a reused UE
// IP: a match owned by a different subscriber is rejected. When the identity
// does not resolve to a subscriber (e.g. an unrecognised SIP-URI local part),
// the UE IP match is trusted.
func belongsToIdentity(ctx context.Context, store rxBindingStore, rec *models.ServingAPN, identity string) bool {
	// The session of a UE that was no subscriber (an emergency APN, TS 29.212
	// §4.5.15.1): there is nobody to compare with.
	if identity == "" || rec.SubscriberID == 0 {
		return true
	}
	sub, err := store.GetSubscriberByIMSI(ctx, identity)
	if err != nil {
		sub, err = store.GetSubscriberByMSISDN(ctx, identity)
	}
	if err != nil {
		return true
	}
	return sub.SubscriberID == rec.SubscriberID
}
