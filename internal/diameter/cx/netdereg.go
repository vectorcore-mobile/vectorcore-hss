package cx

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// HSS-initiated Cx procedures: network initiated de-registration (RTR,
// TS 29.228 §6.1.3) and user profile update (PPR, §6.2.2). The checks run
// at once; the requests are sent in the background (h.async) and their
// outcome is logged. Nothing is retried.

// backgroundTimeout bounds one background RTR/PPR, including its answer.
const backgroundTimeout = 30 * time.Second

var (
	// ErrNotAssigned means the subscriber has no S-CSCF name stored.
	ErrNotAssigned = errors.New("cx: no S-CSCF assigned")
	// ErrNotUnregistered means REMOVE_S-CSCF was asked for an identity that
	// is not Unregistered (TS 29.228 §6.1.3.1).
	ErrNotUnregistered = errors.New("cx: REMOVE_S-CSCF applies only to an unregistered identity")
	// ErrUnsupportedReason means a Reason-Code this action does not offer.
	ErrUnsupportedReason = errors.New("cx: unsupported de-registration reason")
)

func (h *Handlers) background(f func(ctx context.Context)) {
	h.async(func() {
		ctx, cancel := context.WithTimeout(context.Background(), backgroundTimeout)
		defer cancel()
		f(ctx)
	})
}

func (h *Handlers) profileOf(ctx context.Context, sub *models.IMSSubscriber) (*models.IFCProfile, error) {
	if sub.IFCProfileID == nil {
		return nil, nil
	}
	ifc, err := h.store.GetIFCProfileByID(ctx, *sub.IFCProfileID)
	if err == repository.ErrNotFound {
		return nil, nil
	}
	return ifc, err
}

func hasSCSCF(sub *models.IMSSubscriber) bool { return sub.SCSCF != nil && *sub.SCSCF != "" }

func scscfOf(sub *models.IMSSubscriber) string {
	if sub.SCSCFPeer != nil && *sub.SCSCFPeer != "" {
		return *sub.SCSCFPeer
	}
	if sub.SCSCF != nil {
		return *sub.SCSCF
	}
	return ""
}

// SubscriberDeleted informs the S-CSCF that an IMS subscription was removed:
// RTR with PERMANENT_TERMINATION (TS 29.228 §6.1.3.1, "e.g. due to an IMS
// subscription cancellation"). sub is the row as it was before the delete.
// The delete does not depend on the RTA: a refusal, no answer, or identities
// kept because they are emergency registered are logged as warnings.
func (h *Handlers) SubscriberDeleted(sub models.IMSSubscriber) {
	if !hasSCSCF(&sub) {
		return
	}
	h.background(func(ctx context.Context) {
		ifc, err := h.profileOf(ctx, &sub)
		if err != nil {
			h.log.Warn("cx: RTR PERMANENT_TERMINATION not sent: iFC profile lookup failed",
				zap.String("msisdn", sub.MSISDN), zap.Error(err))
			return
		}
		res, err := h.SendRTR(ctx, &sub, ifc, RTRReasonPermanentTermination, "")
		switch {
		case err != nil:
			h.log.Warn("cx: subscriber deleted, RTR PERMANENT_TERMINATION failed",
				zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(&sub)), zap.Error(err))
		case !res.Success():
			h.log.Warn("cx: subscriber deleted, S-CSCF refused RTR PERMANENT_TERMINATION",
				zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(&sub)), zap.Stringer("result", res))
		}
		if err == nil && len(res.EmergencyRegistered) > 0 {
			// §6.1.3.1: emergency registered identities are not de-registered;
			// the HSS would keep their S-CSCF name, but the row is gone.
			h.log.Warn("cx: subscriber deleted, S-CSCF keeps emergency registered identities",
				zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(&sub)),
				zap.Strings("identities", res.EmergencyRegistered))
		}
	})
}

// Deregister is the operator's network initiated de-registration
// (TS 29.228 §6.1.3.1) of the IMS subscriber with this MSISDN:
//   - SERVER_CHANGE: "The HSS shall set the registration state to 'Not
//     Registered' and clear the S-CSCF name for all of the Public
//     Identities affected by the request", then the RTR asks the S-CSCF to
//     de-register the user, who is asked to register again.
//   - REMOVE_S-CSCF: only for an Unregistered identity. After the RTA the
//     HSS sets Not Registered and clears the S-CSCF name, unless the S-CSCF
//     lists identities with emergency registrations, which are kept
//     unchanged. Without an answer the identity is de-registered anyway
//     (§6.1.3.1: "The HSS shall de-register the affected identities and
//     invoke this procedure to inform the S-CSCF").
func (h *Handlers) Deregister(ctx context.Context, msisdn string, reasonCode int) error {
	sub, err := h.store.GetIMSSubscriberByMSISDN(ctx, msisdn)
	if err != nil {
		return err
	}
	if !hasSCSCF(sub) {
		return ErrNotAssigned
	}
	if _, _, _, err := assignmentTarget(sub); err != nil {
		return err
	}
	ifc, err := h.profileOf(ctx, sub)
	if err != nil {
		return err
	}
	snapshot := *sub

	switch reasonCode {
	case RTRReasonServerChange:
		if err := h.setSCSCF(ctx, sub.MSISDN, scscfAssignment{}, models.IMSRegStateNotRegistered, time.Now()); err != nil {
			return err
		}
		h.background(func(ctx context.Context) {
			res, err := h.SendRTR(ctx, &snapshot, ifc, RTRReasonServerChange, "")
			if err != nil || !res.Success() {
				h.log.Warn("cx: RTR SERVER_CHANGE not accepted; the HSS has de-registered the user",
					zap.String("msisdn", snapshot.MSISDN), zap.String("scscf", scscfOf(&snapshot)),
					zap.Stringer("result", res), zap.Error(err))
			}
		})
		return nil

	case RTRReasonRemoveSCSCF:
		if sub.RegState() != models.IMSRegStateUnregistered {
			return ErrNotUnregistered
		}
		h.background(func(ctx context.Context) {
			res, err := h.SendRTR(ctx, &snapshot, ifc, RTRReasonRemoveSCSCF, "")
			if err == nil && len(res.EmergencyRegistered) > 0 {
				h.log.Warn("cx: RTR REMOVE_S-CSCF: emergency registered identities kept, S-CSCF name unchanged",
					zap.String("msisdn", snapshot.MSISDN), zap.String("scscf", scscfOf(&snapshot)),
					zap.Strings("identities", res.EmergencyRegistered), zap.Stringer("result", res))
				return
			}
			if err != nil || !res.Success() {
				h.log.Warn("cx: RTR REMOVE_S-CSCF not accepted; de-registering in the HSS",
					zap.String("msisdn", snapshot.MSISDN), zap.String("scscf", scscfOf(&snapshot)),
					zap.Stringer("result", res), zap.Error(err))
			}
			h.clearIfUnchanged(ctx, &snapshot)
		})
		return nil
	}
	return fmt.Errorf("%w: %d", ErrUnsupportedReason, reasonCode)
}

// clearIfUnchanged sets Not Registered and clears the S-CSCF name, unless
// the assignment changed while the RTR was in flight (a new SAR wins).
func (h *Handlers) clearIfUnchanged(ctx context.Context, was *models.IMSSubscriber) {
	now, err := h.store.GetIMSSubscriberByMSISDN(ctx, was.MSISDN)
	if err != nil {
		h.log.Warn("cx: de-registration not stored: lookup failed", zap.String("msisdn", was.MSISDN), zap.Error(err))
		return
	}
	if !sameAssignment(now, was) {
		h.log.Info("cx: assignment changed during the RTR; keeping it", zap.String("msisdn", was.MSISDN))
		return
	}
	if err := h.setSCSCF(ctx, now.MSISDN, scscfAssignment{}, models.IMSRegStateNotRegistered, time.Now()); err != nil {
		h.log.Warn("cx: de-registration not stored", zap.String("msisdn", was.MSISDN), zap.Error(err))
	}
}

func sameAssignment(a, b *models.IMSSubscriber) bool {
	eq := func(x, y *string) bool { return (x == nil && y == nil) || (x != nil && y != nil && *x == *y) }
	return eq(a.SCSCF, b.SCSCF) && eq(a.SCSCFPeer, b.SCSCFPeer) && eq(a.SCSCFPrivateID, b.SCSCFPrivateID) && a.RegState() == b.RegState()
}

// ProfileChanged pushes the current user profile of the IMS subscriber with
// this MSISDN to its S-CSCF (PPR, TS 29.228 §6.2.2), if an S-CSCF name is
// stored (Registered or Unregistered).
func (h *Handlers) ProfileChanged(msisdn string) {
	h.background(func(ctx context.Context) {
		sub, err := h.store.GetIMSSubscriberByMSISDN(ctx, msisdn)
		if err != nil {
			h.log.Warn("cx: PPR not sent: lookup failed", zap.String("msisdn", msisdn), zap.Error(err))
			return
		}
		h.pushProfile(ctx, sub)
	})
}

// IFCProfileChanged pushes the user profile to the S-CSCF of every IMS
// subscriber that uses iFC profile ifcID and has an S-CSCF name stored.
func (h *Handlers) IFCProfileChanged(ifcID int) {
	h.background(func(ctx context.Context) {
		subs, err := h.store.ListAllIMSSubscribers(ctx)
		if err != nil {
			h.log.Warn("cx: PPR not sent: listing IMS subscribers failed", zap.Int("ifc_profile_id", ifcID), zap.Error(err))
			return
		}
		for i := range subs {
			if subs[i].IFCProfileID != nil && *subs[i].IFCProfileID == ifcID {
				h.pushProfile(ctx, &subs[i])
			}
		}
	})
}

func (h *Handlers) pushProfile(ctx context.Context, sub *models.IMSSubscriber) {
	if !hasSCSCF(sub) {
		return
	}
	ifc, err := h.profileOf(ctx, sub)
	if err != nil {
		h.log.Warn("cx: PPR not sent: iFC profile lookup failed", zap.String("msisdn", sub.MSISDN), zap.Error(err))
		return
	}
	res, err := h.SendPPR(ctx, sub, ifc)
	switch {
	case err != nil:
		h.log.Warn("cx: PPR failed", zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(sub)), zap.Error(err))
	case res.ExperimentalResultCode == DiameterErrorUserUnknown:
		// TS 29.228 §6.2.2.1: the S-CSCF does not hold the user.
		h.log.Warn("cx: PPR: S-CSCF does not know the user (DIAMETER_ERROR_USER_UNKNOWN)",
			zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(sub)))
	case !res.Success():
		h.log.Warn("cx: PPR refused", zap.String("msisdn", sub.MSISDN), zap.String("scscf", scscfOf(sub)), zap.Stringer("result", res))
	}
}
