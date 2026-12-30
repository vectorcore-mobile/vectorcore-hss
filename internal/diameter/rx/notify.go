package rx

import (
	"context"
	"fmt"
	"sort"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
)

// Telling the AF about its service data flows (PCRF-4): TS 29.214 §4.4.1,
// §4.4.2 and §4.4.6.2.
//
// Each Rx media component with a bearer gets one PCC rule, or one for each
// Flow-Status of its flows. The PCRF asks the
// PCEF to confirm the resource allocation of every rule it installs (TS
// 29.212 §4.5.2: Event-Trigger SUCCESSFUL_RESOURCE_ALLOCATION and
// Resource-Allocation-Notification ENABLE_NOTIFICATION). The PCEF reports a
// rule that "could not be activated or has been terminated" the same way,
// PCC-Rule-Status INACTIVE (§4.5.6), so the confirmation tells them apart: a
// rule reported INACTIVE after its allocation was confirmed lost its bearer
// (Specific-Action INDICATION_OF_RELEASE_OF_BEARER), one reported before
// never got resources (INDICATION_OF_FAILED_RESOURCES_ALLOCATION). Operator
// decision 2026-12-14. Loss of bearer (TEMPORARILY_INACTIVE) is not
// reported: the PCRF does not subscribe to LOSS_OF_BEARER (operator decision
// 2026-12-14).

const (
	// Specific-Action values (TS 29.214 §5.3.13).
	SpecificActionReleaseOfBearer           = 4
	SpecificActionFailedResourcesAllocation = 9

	avpFlows                = uint32(510) // TS 29.214 §5.3.10, Grouped, M,V
	avpMediaComponentStatus = uint32(549) // §5.3.48, Unsigned32, V

	// Media-Component-Status values (§5.3.48).
	mediaComponentActive   = 0
	mediaComponentInactive = 1
	mediaStatusNotGiven    = -1

	// ruleFailureResourceAllocationFailure, Rule-Failure-Code
	// RESOURCE_ALLOCATION_FAILURE (TS 29.212 §5.3.38).
	ruleFailureResourceAllocationFailure = 10
	// ruleFailurePSToCSHandover: "the PCC rule could not be maintained
	// because of PS to CS handover" (§5.3.38).
	ruleFailurePSToCSHandover = 13
)

// ruleEvent is what happened to one rule of an Rx session.
type ruleEvent struct {
	action    uint32 // Specific-Action
	component uint32 // Media-Component-Number
	status    int    // Media-Component-Status, for FAILED_RESOURCES_ALLOCATION
}

// affectedMedia is a media component in a RAR, with its
// Media-Component-Status or mediaStatusNotGiven.
type affectedMedia struct {
	component uint32
	status    int
}

// addMedia adds the media component of e. It can have more than one rule: it
// is active only if every reported one is, and inactive if one is gone.
func addMedia(media []affectedMedia, e ruleEvent) []affectedMedia {
	for i := range media {
		if media[i].component != e.component {
			continue
		}
		switch {
		case media[i].status == mediaComponentInactive || e.status == mediaComponentInactive:
			media[i].status = mediaComponentInactive
		case media[i].status != e.status:
			media[i].status = mediaStatusNotGiven
		}
		return media
	}
	return append(media, affectedMedia{e.component, e.status})
}

// GxRuleReport takes the Charging-Rule-Reports of a CCR-U on the Gx session
// gxSessionID (gx.Handlers.OnRuleReport). The CCA does not wait.
func (h *Handlers) GxRuleReport(gxSessionID string, reports []gx.RuleReport) {
	h.async(func() { h.applyRuleReports(gxSessionID, reports) })
}

// applyRuleReports updates the Rx sessions bound to gxSessionID from the
// reports, then informs each AF that subscribed (TS 29.214 §4.4.6.2: "the
// PCRF shall inform the AF accordingly if the AF has previously subscribed
// using the Specific-Action AVP in the AAR command").
func (h *Handlers) applyRuleReports(gxSessionID string, reports []gx.RuleReport) {
	type outcome struct {
		sid, host, realm string
		events           []ruleEvent
		abort            bool
		cause            uint32 // Abort-Cause
	}
	var out []outcome

	h.mu.Lock()
	for sid, s := range h.sessions {
		if s.gxSessionID != gxSessionID || s.aborted {
			continue
		}
		var events []ruleEvent
		lost := false // a rule failed or ended
		cause := uint32(AbortCauseBearerReleased)
		for _, r := range reports {
			for _, name := range r.Names {
				mc, ok := s.components[name]
				if !ok {
					continue
				}
				switch {
				case r.Status == gx.PCCRuleStatusActive && r.FailureCode < 0:
					// TS 29.212 §4.5.2: the PCEF confirms that "the resources
					// associated to a PCC rule are successfully allocated".
					s.allocated[name] = true
					// TS 29.214 §5.3.13, INDICATION_OF_SUCCESSFUL_RESOURCES_ALLOCATION:
					// "the resources requested for particular service
					// information have been successfully allocated".
					events = append(events, ruleEvent{specificActionSuccessfulAllocation, mc, mediaStatusNotGiven})
				case r.Status == gx.PCCRuleStatusInactive:
					// TS 29.212 §4.5.6 / §4.5.12: the rule is removed at the
					// PCEF ("When the PCRF receives PCC-Rule-Status set to
					// INACTIVE, the PCRF does not need request the PCEF to
					// remove the inactive PCC rule").
					action, status := uint32(SpecificActionFailedResourcesAllocation), mediaComponentInactive
					if s.allocated[name] {
						action, status = SpecificActionReleaseOfBearer, mediaStatusNotGiven
					}
					// TS 29.212 §A.3.6, §B.3.11: the bearer ended because of
					// the PS to CS handover (SRVCC). TS 29.214 §5.3.1: "used
					// when the PCRF needs to initiate the AF session
					// termination due to PS to CS handover".
					if r.FailureCode == ruleFailurePSToCSHandover {
						cause = AbortCausePSToCSHandover
					}
					lost = true
					delete(s.components, name)
					delete(s.allocated, name)
					delete(s.chargingIDs, name)
					events = append(events, ruleEvent{action, mc, status})
				case r.Status == gx.PCCRuleStatusTemporarilyInactive:
					h.log.Info("rx: rule temporarily inactive (loss of bearer); not reported to the AF",
						zap.String("session", sid), zap.String("rule", name))
				case r.FailureCode >= 0:
					// A rule that stays installed but failed: "If the
					// modification of a currently active PCC rule using PUSH
					// mode fails, the PCEF shall retain the existing PCC rule
					// as active" (TS 29.212 §4.5.12). TS 29.214 §4.4.2: the
					// AF gets INDICATION_OF_FAILED_RESOURCES_ALLOCATION, with the
					// Media-Component-Status "according to the status reported for
					// the related PCC/QoS rules" (NOTE 6): none if the PCEF gave none.
					status := mediaStatusNotGiven
					if r.Status == gx.PCCRuleStatusActive {
						status = mediaComponentActive
					}
					events = append(events, ruleEvent{SpecificActionFailedResourcesAllocation, mc, status})
				}
			}
		}
		if len(events) == 0 {
			continue
		}
		o := outcome{sid: sid, host: s.afHost, realm: s.afRealm, cause: cause}
		for _, e := range events {
			if s.actions[e.action] {
				o.events = append(o.events, e)
			}
		}
		// "When all the service data flows within the AF session are
		// affected, the PCRF shall inform the AF by sending an ASR"
		// (§4.4.6.2), sent like the other notifications only to an AF that
		// subscribed (operator decision 2026-12-14).
		if lost && len(s.components) == 0 && len(o.events) > 0 {
			o.abort = true
			s.aborted = true
		}
		h.log.Info("rx: PCEF reported rules", zap.String("session", sid), zap.String("gx_session", gxSessionID),
			zap.Int("affected", len(events)), zap.Int("notified", len(o.events)), zap.Bool("abort", o.abort))
		if len(o.events) > 0 {
			out = append(out, o)
		}
	}
	h.mu.Unlock()

	for _, o := range out {
		o := o
		if o.abort {
			h.async(func() { h.sendASR(o.sid, o.host, o.realm, o.cause) })
			h.afterFunc(h.abortGrace, func() { h.dropAborted(o.sid) })
			continue
		}
		byAction := map[uint32][]affectedMedia{}
		for _, e := range o.events {
			byAction[e.action] = addMedia(byAction[e.action], e)
		}
		for action, media := range byAction {
			action, media := action, media
			h.async(func() { h.sendRAR(o.sid, o.host, o.realm, action, media) })
		}
	}
}

// installFailed reports the rules of a Gx RAR that was not carried out:
// rules new to the Rx session were never installed (INACTIVE), rules it
// already held stay as they were (TS 29.212 §4.5.12, "the PCEF shall retain
// the existing PCC rule").
func (h *Handlers) installFailed(gxSessionID string, newRules, existing []string) {
	var reports []gx.RuleReport
	if len(newRules) > 0 {
		reports = append(reports, gx.RuleReport{Names: newRules, Status: gx.PCCRuleStatusInactive,
			FailureCode: ruleFailureResourceAllocationFailure})
	}
	if len(existing) > 0 {
		reports = append(reports, gx.RuleReport{Names: existing, Status: gx.PCCRuleStatusActive,
			FailureCode: ruleFailureResourceAllocationFailure})
	}
	h.applyRuleReports(gxSessionID, reports)
}

// installOutcome handles the RAA of the Gx RAR that installed rules. TS
// 29.212 §4.5.12: "the PCEF shall communicate the failure to the PCRF in the
// RAA response to the RAR if the validation of the PCC Rule was
// unsuccessful", in Charging-Rule-Reports. An RAA with a non-success result
// and no report means the RAR was not carried out (RFC 6733 §7.1: the result
// "indicates whether a particular request was completed successfully"), so
// none of its rules were installed or modified.
func (h *Handlers) installOutcome(gxSessionID string, raa *diam.Message, newRules, existing []string) {
	if reports := gx.RuleReports(raa); len(reports) > 0 {
		h.applyRuleReports(gxSessionID, reports)
		return
	}
	if code := answerResult(raa); code/1000 != 2 {
		h.log.Warn("rx: Gx RAR for the AF session rules failed", zap.String("gx_session", gxSessionID),
			zap.Uint32("result", code))
		h.installFailed(gxSessionID, newRules, existing)
	}
}

// answerResult returns the Result-Code of ans, or its Experimental-Result-Code.
func answerResult(ans *diam.Message) uint32 {
	if a, err := ans.FindAVP(avp.ResultCode, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.Unsigned32); ok {
			return uint32(v)
		}
	}
	if a, err := ans.FindAVP(avp.ExperimentalResult, 0); err == nil && a != nil {
		if g, ok := a.Data.(*diam.GroupedAVP); ok {
			for _, c := range g.AVP {
				if c.Code == avp.ExperimentalResultCode {
					if v, ok := c.Data.(datatype.Unsigned32); ok {
						return uint32(v)
					}
				}
			}
		}
	}
	return 0
}

// sendRAR sends an Rx Re-Auth-Request to the AF (TS 29.214 §5.6.3): "the
// affected IP Flows encoded in the Flows AVP, the cause encoded in the
// Specific-Action AVP" (§4.4.6.2). One rule is one media component; a Flows
// AVP without Flow-Number "refers to all Flows matching the media component
// number" (§5.3.10). A Media-Component-Status goes with a failed allocation:
// without it the AF takes the rules of the component as inactive (§5.3.48),
// also when a failed change left them in place. Content-Version is not sent: MediaComponentVersioning
// is not supported.
func (h *Handlers) sendRAR(sid, afHost, afRealm string, action uint32, media []affectedMedia, more ...*diam.AVP) {
	sort.Slice(media, func(i, j int) bool { return media[i].component < media[j].component })
	if afHost == "" || afRealm == "" {
		h.log.Warn("rx: RAR not sent: AF Origin-Host/Realm not known", zap.String("session", sid))
		return
	}
	conn, ok := h.peers.GetConn(afHost)
	if !ok {
		h.log.Warn("rx: RAR not sent: AF not connected", zap.String("session", sid), zap.String("af", afHost))
		return
	}
	msg := diam.NewRequest(cmdRAR, AppIDRx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(afRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(afHost))
	msg.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDRx))
	msg.NewAVP(avpSpecificAction, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(action))
	for _, a := range append(mediaFlowsAVPs(media), more...) {
		msg.AddAVP(a)
	}
	var components []uint32
	for _, m := range media {
		components = append(components, m.component)
	}
	ans, err := h.exchange(conn, msg, sid)
	switch {
	case err != nil:
		h.log.Warn("rx: RAR failed", zap.String("session", sid), zap.String("af", afHost), zap.Error(err))
	case answerResult(ans) != diam.Success:
		h.log.Warn("rx: RAA error", zap.String("session", sid), zap.String("af", afHost), zap.Uint32("result", answerResult(ans)))
	default:
		h.log.Info("rx: AF informed", zap.String("session", sid), zap.Uint32("specific_action", action),
			zap.Uint32s("media_components", components))
	}
}

// mediaFlowsAVPs is one Flows AVP for each media component, with its status.
// Table 5.3.0.1: Media-Component-Status must have the V bit and must not have
// the M bit.
func mediaFlowsAVPs(media []affectedMedia) []*diam.AVP {
	var out []*diam.AVP
	for _, m := range media {
		a := flowsAVPs([]uint32{m.component})[0]
		if m.status != mediaStatusNotGiven {
			g := a.Data.(*diam.GroupedAVP)
			g.AVP = append(g.AVP, diam.NewAVP(avpMediaComponentStatus, avp.Vbit, Vendor3GPP, datatype.Unsigned32(m.status)))
			a = diam.NewAVP(avpFlows, avp.Mbit|avp.Vbit, Vendor3GPP, g)
		}
		out = append(out, a)
	}
	return out
}

// flowsAVPs is one Flows AVP for each media component.
func flowsAVPs(components []uint32) []*diam.AVP {
	var out []*diam.AVP
	for _, mc := range components {
		out = append(out, diam.NewAVP(avpFlows, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpMediaComponentNumber, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(mc)),
		}}))
	}
	return out
}

// exchange writes a PCRF-initiated request and waits for its answer
// (HandleAnswer), up to asaTimeout.
func (h *Handlers) exchange(conn diam.Conn, msg *diam.Message, sid string) (*diam.Message, error) {
	wait, err := h.send(conn, msg, sid)
	if err != nil {
		return nil, err
	}
	return wait()
}

// send writes a request and returns a function that waits for its answer.
// The answer is matched by Hop-by-Hop and End-to-End Identifiers and
// Session-Id (RFC 6733 §3).
func (h *Handlers) send(conn diam.Conn, msg *diam.Message, sid string) (func() (*diam.Message, error), error) {
	key := txKey{msg.Header.HopByHopID, msg.Header.EndToEndID, sid}
	ch := make(chan *diam.Message, 1)
	h.pendingMu.Lock()
	h.pending[key] = ch
	h.pendingMu.Unlock()
	done := func() {
		h.pendingMu.Lock()
		delete(h.pending, key)
		h.pendingMu.Unlock()
	}
	if _, err := msg.WriteTo(conn); err != nil {
		done()
		return nil, err
	}
	return func() (*diam.Message, error) {
		defer done()
		ctx, cancel := context.WithTimeout(context.Background(), h.asaTimeout)
		defer cancel()
		select {
		case ans := <-ch:
			return ans, nil
		case <-ctx.Done():
			return nil, fmt.Errorf("rx: no answer to command %d", msg.Header.CommandCode)
		}
	}, nil
}

// subscribedActions returns the Specific-Actions of an AAR.
func subscribedActions(actions []datatype.Enumerated) map[uint32]bool {
	out := map[uint32]bool{}
	for _, a := range actions {
		out[uint32(a)] = true
	}
	return out
}
