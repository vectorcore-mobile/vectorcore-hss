package rx

import (
	"context"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/policy"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// AAR handles AA-Request from the P-CSCF (command 265).
// It installs dedicated bearer rules on the PGW via a Gx RAR, then returns AAA.
func (h *Handlers) AAR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var aar AAR
	if err := msg.Unmarshal(&aar); err != nil {
		h.log.Error("rx: AAR unmarshal failed", zap.Error(err))
		return unableToComply(msg, h.originHost, h.originRealm), err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// TS 29.214 §4.4.7: a P-CSCF restoration request keeps no Rx session.
	if int(aar.RxRequestType) == RxRequestTypePCSCFRestoration {
		return h.restoration(ctx, msg, &aar), nil
	}

	sessionID := string(aar.SessionID)
	identity := extractSubscriberID(aar.SubscriptionIDs)
	offered := gx.OfferedFeatures(msg)

	h.log.Debug("rx: AAR", zap.String("session", sessionID), zap.String("subscriber", identity),
		zap.Int("media_components", len(aar.MediaComponents)))

	// TS 29.214 §5.3.8: "If any of these restrictions is not observed by the
	// AF, the server shall send an error response to the AF containing the
	// Experimental-Result-Code AVP with value FILTER_RESTRICTIONS." Nothing
	// of the AAR is applied.
	if fd, restriction := restrictedFilter(aar.MediaComponents); restriction != "" {
		h.log.Warn("rx: AAR refused: Flow-Description restriction", zap.String("session", sessionID),
			zap.String("flow_description", fd), zap.String("restriction", restriction))
		ans := buildRxExperimentalAnswer(msg, aar.SessionID, h.originHost, h.originRealm, DiameterFilterRestrictions)
		addNegotiatedFeatures(ans, offered)
		return ans, nil
	}

	// An AAR on an existing Rx session modifies it (TS 29.214 §4.4.2) and
	// keeps the binding made by the initial AAR. Session binding and its
	// failure answer apply to the initial AAR (§4.4.1). An Rx session this
	// PCRF does not hold (e.g. after a restart) is bound like an initial one.
	// An aborted Rx session (its Gx session ended, TS 29.214 §4.4.6.1) has
	// no binding left: the AAR is bound again like an initial one.
	h.mu.Lock()
	prev, modification := h.sessions[sessionID]
	if modification && prev.aborted {
		modification = false
	}
	h.mu.Unlock()

	var gxSessionID, pgwPeer, pgwRealm string
	var access models.AccessInfo
	var arp *gx.ARP
	if modification {
		gxSessionID, pgwPeer, pgwRealm = prev.gxSessionID, prev.pgwPeer, prev.pgwRealm
		if rec, err := h.store.GetServingAPNBySession(ctx, gxSessionID); err == nil {
			access = rec.AccessInfo
		}
		h.log.Debug("rx: AAR modifies Rx session", zap.String("subscriber", identity),
			zap.String("gx_session", gxSessionID))
	} else {
		gxRec, binding, err := bindRxToGxSession(ctx, h.store, identity, []byte(aar.FramedIPAddress), avputil.FramedIPv6PrefixRaw(msg))
		if err == repository.ErrNotFound {
			// TS 29.214 §4.4.1: "If the PCRF fails in executing session
			// binding, the PCRF responds to the AF with an AA-Answer
			// including the Experimental-Result-Code AVP set to the value
			// IP-CAN_SESSION_NOT_AVAILABLE."
			h.log.Warn("rx: AAR session binding failed: no IP-CAN session for the UE address",
				zap.String("subscriber", identity), zap.String("session", sessionID))
			ans := buildRxExperimentalAnswer(msg, aar.SessionID, h.originHost, h.originRealm, DiameterIPCANSessionNotAvailable)
			addNegotiatedFeatures(ans, offered)
			return ans, nil
		}
		if err != nil {
			// A lookup error is not a binding failure: RFC 6733 §7.1.5
			// DIAMETER_UNABLE_TO_COMPLY in Result-Code.
			h.log.Error("rx: AAR Gx session lookup failed", zap.String("subscriber", identity), zap.Error(err))
			ans := buildRxResultAnswer(msg, aar.SessionID, h.originHost, h.originRealm, diam.UnableToComply)
			addNegotiatedFeatures(ans, offered)
			return ans, nil
		}
		gxSessionID, pgwPeer, access = *gxRec.PCRFSessionID, *gxRec.ServingPGWPeer, gxRec.AccessInfo
		if gxRec.ServingPGWRealm != nil {
			pgwRealm = *gxRec.ServingPGWRealm
		}
		h.log.Debug("rx: AAR bound to Gx session", zap.String("subscriber", identity),
			zap.String("binding", binding), zap.String("gx_session", gxSessionID),
			zap.String("apn", gxRec.APNName))

		if h.pcrf.IsEmergencyAPN(gxRec.APNName) {
			// TS 29.214 §4.4.1: without an emergency service URN, "and the
			// PCRF binds the IMS service session to an IP-CAN session
			// established to an Emergency APN, the PCRF shall return an AAA
			// command with Experimental-Result-Code AVP set to the value
			// UNAUTHORIZED_NON_EMERGENCY_SESSION".
			if !emergencyURN(string(aar.ServiceURN)) && !signallingOnly(aar.MediaComponents) {
				h.log.Warn("rx: AAR refused: no emergency Service-URN on an emergency APN", zap.String("session", sessionID),
					zap.String("apn", gxRec.APNName), zap.String("service_urn", string(aar.ServiceURN)))
				ans := buildRxExperimentalAnswer(msg, aar.SessionID, h.originHost, h.originRealm, DiameterUnauthorizedNonEmergencySession)
				addNegotiatedFeatures(ans, offered)
				return ans, nil
			}
			arp = h.emergencyARP(ctx, gxRec.APNName)
		}
	}

	var ruleNames []string
	ruleComponents := map[string]uint32{}
	var wait func() (*diam.Message, error)
	var ruleDefs []*diam.AVP

	// Store the Rx session: its rules (those of earlier AARs too, until the
	// PCEF reports them inactive or the STR removes them) and, from the
	// initial AAR, the Specific-Actions the AF subscribed to.
	sess := &rxSession{
		imsi:        identity,
		gxSessionID: gxSessionID,
		pgwPeer:     pgwPeer,
		pgwRealm:    pgwRealm,
		components:  map[string]uint32{},
		allocated:   map[string]bool{},
		service:     map[uint32]*serviceComponent{},
		arp:         arp,
		actions:     subscribedActions(aar.SpecificActions),
		afHost:      string(aar.OriginHost),
		afRealm:     string(aar.OriginRealm),
	}
	var newRules, existing []string
	h.mu.Lock()
	if modification {
		if cur, ok := h.sessions[sessionID]; ok {
			sess.actions = cur.actions
			sess.forked = cur.forked
			sess.arp = cur.arp
			sess.chargingIDs = maps.Clone(cur.chargingIDs)
			sess.chargingIDSent = cur.chargingIDSent
			for n, mc := range cur.components {
				sess.components[n] = mc
			}
			for n := range cur.allocated {
				sess.allocated[n] = true
			}
			for n, c := range cur.service {
				sess.service[n] = c
			}
		}
	}
	// The rules of the AAR's media components that get a bearer, all in a
	// single Gx RAR. Sending one RAR per rule would result in multiple
	// simultaneous requests on the same session, which many DRAs and PGWs
	// reject with DIAMETER_UNABLE_TO_DELIVER (3002).
	rules, removed := h.updateService(sess, sessionID, aar.MediaComponents, aar.SIPForking == sipForkingSeveralDialogues)
	for _, n := range removed {
		// Gone at the AF's own request: not reported to it later.
		delete(sess.components, n)
		delete(sess.allocated, n)
		delete(sess.chargingIDs, n)
	}
	for _, r := range rules {
		ruleDefs = append(ruleDefs, buildRxRuleDefinition(r))
		ruleNames = append(ruleNames, r.name)
		ruleComponents[r.name] = r.component
	}
	for _, n := range ruleNames {
		if _, ok := sess.components[n]; ok {
			existing = append(existing, n)
		} else {
			newRules = append(newRules, n)
		}
		sess.components[n] = ruleComponents[n]
	}
	_, haveID := sessionChargingID(access)
	giveID := haveID && !sess.chargingIDSent
	if giveID {
		sess.chargingIDSent = true
	}
	h.sessions[sessionID] = sess
	// The AF wants the charging identifiers and the session has none: ask for
	// those of the rules (TS 29.212 §4.5.4.4). The event trigger stays as long
	// as an Rx session of the Gx session needs it.
	ruleIDs := sess.actions[specificActionChargingCorrelationExchange] && !haveID
	idTrigger := ruleIDs
	for _, s := range h.sessions {
		if s.gxSessionID == gxSessionID && s.actions[specificActionChargingCorrelationExchange] {
			idTrigger = true
		}
	}
	h.mu.Unlock()

	// The RAR goes out once the session holds its rules, so that a report
	// the PCEF sends right away finds them.
	if len(ruleDefs) > 0 {
		var err error
		wait, err = h.sendGxRAR(pgwPeer, pgwRealm, gxSessionID, ruleDefs, removed, gx.RuleEventTriggers(idTrigger), ruleIDs)
		if err != nil {
			h.log.Error("rx: AAR Gx RAR failed", zap.String("subscriber", identity), zap.Error(err))
		} else {
			h.log.Debug("rx: AAR dedicated bearers requested",
				zap.String("subscriber", identity), zap.Strings("rules", ruleNames), zap.Strings("removed", removed))
		}
	} else if len(removed) > 0 {
		if err := h.sendGxRARRemove(pgwPeer, pgwRealm, gxSessionID, removed); err != nil {
			h.log.Error("rx: AAR Gx RAR remove failed", zap.String("subscriber", identity), zap.Error(err))
		} else {
			h.log.Debug("rx: AAR dedicated bearers removed",
				zap.String("subscriber", identity), zap.Strings("rules", removed))
		}
	}

	h.log.Debug("rx: AAR success", zap.String("subscriber", identity), zap.Int("rules", len(ruleNames)))
	ans := buildRxAnswer(msg, aar.SessionID, h.originHost, h.originRealm)
	if !modification {
		// The first answer of the Rx session (TS 29.214 §5.4.1).
		addNegotiatedFeatures(ans, offered)
	}
	addAccessInfo(ans, access, giveID)
	if len(ruleNames) == 0 {
		return ans, nil
	}

	// The outcome of the rule installation (TS 29.214 §4.4.1: "The
	// acknowledgement towards the AF should take place before or in parallel
	// with any required PCC Rule provisioning towards the PCEF"). A RAR that
	// could not be sent, the PGW not being connected, is a failure of every
	// rule in it (operator decision 2026-12-14).
	follow := func() {
		if wait == nil {
			h.installFailed(gxSessionID, newRules, existing)
			return
		}
		raa, err := wait()
		if err != nil {
			// No RAA: the outcome is not known; nothing is reported.
			h.log.Warn("rx: no Gx RAA for the AF session rules", zap.String("session", sessionID),
				zap.String("gx_session", gxSessionID), zap.Error(err))
			return
		}
		h.installOutcome(gxSessionID, raa, newRules, existing)
	}
	return h.answerThen(conn, msg, ans, follow), nil
}

// bearerRule is one PCC rule for a media component.
type bearerRule struct {
	name       string
	component  uint32 // Media-Component-Number
	status     datatype.Enumerated
	qos        policy.IMSMediaQoS
	arp        gx.ARP
	bwDL, bwUL uint32
	flows      []string // Flow-Descriptions
}

// updateService updates the session's service information with the media
// components of an AAR. It returns the rules of these components and the
// installed rules they no longer have.
func (h *Handlers) updateService(sess *rxSession, sessionID string, components []MediaComponentDescription, several bool) (rules []bearerRule, removed []string) {
	var numbers []uint32
	add := func(n uint32) {
		if !slices.Contains(numbers, n) {
			numbers = append(numbers, n)
		}
	}
	for _, mc := range components {
		add(uint32(mc.MediaComponentNumber))
	}
	if several {
		sess.forked = true
	} else if sess.forked && len(components) > 0 {
		// TS 29.214 §A.3.2, the first AAR for a single dialogue again: "the
		// PCRF shall update installed PCC Rules information and
		// Authorized-QoS information to match only the requirements of the
		// service information within this AA request", which is "the full
		// service information".
		sess.forked = false
		for n := range sess.service {
			add(n)
		}
		sess.service = map[uint32]*serviceComponent{}
	}
	merge := mergeComponent
	if several {
		merge = mergeForked
	}
	for _, mc := range components {
		n := uint32(mc.MediaComponentNumber)
		if c := merge(sess.service[n], mc); c != nil {
			sess.service[n] = c
		} else {
			delete(sess.service, n)
		}
	}
	wanted := map[string]bool{}
	for _, n := range numbers {
		c := sess.service[n]
		// AF signalling (the P-CSCF's SIP path) stays on the IMS APN's
		// default bearer with the APN's QCI/ARP. A rule with its own QoS
		// would not bind to that bearer and the P-GW would create a
		// dedicated bearer at IMS registration.
		if c == nil || c.signalling() {
			continue
		}
		q, ok := policy.IMSMediaQoSFor(c.imsMediaType())
		if !ok {
			continue
		}
		// All rules of a component have its QCI and ARP, RTCP too (TS 29.213
		// table 6.3.1 NOTE 1), so they share its bearer.
		for i, g := range c.groups() {
			r := bearerRule{name: rxChargingRuleName(sessionID, n), component: n, status: g.status, qos: q,
				// Voice and video bearers must not pre-empt others and may
				// be pre-empted.
				arp: gx.ARP{Priority: q.ARPPriority, Capability: preemptionCapabilityDisabled, Vulnerability: preemptionVulnerabilityEnabled}}
			if sess.arp != nil {
				r.arp = *sess.arp
			}
			if i > 0 {
				r.name = fmt.Sprintf("%s-%d", r.name, i+1)
			}
			r.bwDL, r.bwUL = c.bandwidth(g.flows, q.DefaultBW)
			for _, f := range g.flows {
				r.flows = append(r.flows, f.descriptions...)
			}
			rules = append(rules, r)
			wanted[r.name] = true
		}
	}
	// "This value shall be used to remove all associated IP flow(s)" (TS
	// 29.214 §5.3.11, REMOVED).
	for name, n := range sess.components {
		if slices.Contains(numbers, n) && !wanted[name] {
			removed = append(removed, name)
		}
	}
	slices.Sort(removed)
	return rules, removed
}

// buildRxRuleDefinition builds the Charging-Rule-Definition of a rule. AVP
// ordering follows 3GPP TS 29.212 and PyHSS reference:
//
//	Charging-Rule-Name → Flow-Information(s) → Flow-Status → QoS-Information → Precedence
func buildRxRuleDefinition(r bearerRule) *diam.AVP {
	// Flow-Information: one AVP per flow description.
	var flowAVPs []*diam.AVP
	for _, fd := range r.flows {
		flowAVPs = append(flowAVPs, buildRxFlowInformation(fd))
	}

	// QoS-Information for this bearer.
	qosAVPs := []*diam.AVP{
		diam.NewAVP(avpGxQoSClassIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(r.qos.QCI)),
		diam.NewAVP(avpGxAllocationRetentionPri, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpGxPriorityLevel, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.arp.Priority)),
			diam.NewAVP(avpGxPreemptionCapability, avp.Vbit, Vendor3GPP, datatype.Enumerated(r.arp.Capability)),
			diam.NewAVP(avpGxPreemptionVulnerability, avp.Vbit, Vendor3GPP, datatype.Enumerated(r.arp.Vulnerability)),
		}}),
		diam.NewAVP(avpMaxRequestedBWDL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwDL)),
		diam.NewAVP(avpMaxRequestedBWUL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwUL)),
	}
	if r.qos.GBR {
		qosAVPs = append(qosAVPs,
			diam.NewAVP(avpGxGuaranteedBitrateDL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwDL)),
			diam.NewAVP(avpGxGuaranteedBitrateUL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwUL)),
		)
	}

	// Assemble the rule definition in spec order.
	ruleAVPs := []*diam.AVP{
		diam.NewAVP(avpGxChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(r.name)),
	}
	ruleAVPs = append(ruleAVPs, flowAVPs...)
	ruleAVPs = append(ruleAVPs,
		diam.NewAVP(avpGxFlowStatus, avp.Mbit|avp.Vbit, Vendor3GPP, r.status), // "the PCRF shall set the appropriate gate status" (TS 29.214 §4.4.3)
		diam.NewAVP(avpGxQoSInformation, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: qosAVPs}),
		diam.NewAVP(avpGxPrecedence, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.qos.Precedence)),
	)
	return diam.NewAVP(avpGxChargingRuleDefinition, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: ruleAVPs})
}

// answerThen sends the AAA, then runs f in the background. "If the PCRF needs
// to terminate the Rx session before it has sent the AA Answer, the PCRF
// shall send the AA Answer immediately and before the AS Request" (TS 29.214
// §4.4.1): the AAA is written here, before f can send an ASR or RAR, and the
// handler returns no answer for the server to write. Without a connection
// (unit tests) the answer is returned after f.
func (h *Handlers) answerThen(conn diam.Conn, req, ans *diam.Message, f func()) *diam.Message {
	if conn == nil {
		h.async(f)
		return ans
	}
	avputil.AddProxyInfo(req, ans) // RFC 6733 §6.2
	if _, err := ans.WriteTo(conn); err != nil {
		h.log.Error("rx: AAA write failed", zap.Error(err))
	}
	h.async(f)
	return nil
}

func buildRxFlowInformation(fd string) *diam.AVP {
	dir := detectFlowDirectionFromRxFlowDescription(fd)

	effectiveFD, _ := gx.PermitOut(fd)

	return diam.NewAVP(avpGxFlowInformation, avp.Vbit, Vendor3GPP,
		&diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avpFlowDescription, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.IPFilterRule(effectiveFD)),
			diam.NewAVP(avpGxFlowDirection, avp.Vbit, Vendor3GPP, datatype.Enumerated(dir)),
		}},
	)
}

func detectFlowDirectionFromRxFlowDescription(fd string) uint32 {
	lower := strings.ToLower(strings.TrimSpace(fd))
	switch {
	case strings.HasPrefix(lower, "permit out"):
		return flowDirectionDownlink
	case strings.HasPrefix(lower, "permit in"):
		return flowDirectionUplink
	default:
		return flowDirectionBidirectional
	}
}

// STR handles Session-Termination-Request from the P-CSCF (command 275).
// It removes the dedicated bearer rules installed during AAR via a Gx RAR.
func (h *Handlers) STR(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var str STR
	if err := msg.Unmarshal(&str); err != nil {
		h.log.Error("rx: STR unmarshal failed", zap.Error(err))
		return unableToComply(msg, h.originHost, h.originRealm), err
	}

	sessionID := string(str.SessionID)
	h.log.Debug("rx: STR", zap.String("session", sessionID))

	h.mu.Lock()
	sess, ok := h.sessions[sessionID]
	if ok {
		delete(h.sessions, sessionID)
	}
	h.mu.Unlock()

	if !ok {
		// No Rx session with this Session-Id. RFC 6733 §8.4.2: the STA's
		// Result-Code "MAY contain an indication that an error occurred while
		// servicing the STR"; §7.1.5 DIAMETER_UNKNOWN_SESSION_ID (5002), "The
		// request contained an unknown Session-Id", a base code, so in
		// Result-Code (TS 29.214 §5.5 puts only its own values in
		// Experimental-Result). TS 29.214 §4.4.2 answers an AAR on an unknown
		// Rx session the same way. There are no resources to free (§4.4.4).
		h.log.Warn("rx: STR for an unknown Rx session", zap.String("session", sessionID))
		return buildRxResultAnswer(msg, str.SessionID, h.originHost, h.originRealm, diam.UnknownSessionID), nil
	}

	// After an ASR the Gx session is gone (TS 29.213 §4.x IP-CAN session
	// termination steps 11-12: STR/STA only); no rules to remove.
	if sess.aborted {
		h.log.Debug("rx: STR after ASR", zap.String("session", sessionID))
	} else if names := sess.ruleNames(); len(names) > 0 {
		if err := h.sendGxRARRemove(sess.pgwPeer, sess.pgwRealm, sess.gxSessionID, names); err != nil {
			h.log.Error("rx: STR Gx RAR remove failed",
				zap.String("session", sessionID), zap.Error(err))
		} else {
			h.log.Debug("rx: STR dedicated bearers removed",
				zap.String("imsi", sess.imsi), zap.Strings("rules", names))
		}
	}

	h.log.Debug("rx: STR success", zap.String("session", sessionID))
	return buildRxAnswer(msg, str.SessionID, h.originHost, h.originRealm), nil
}

// sendGxRAR sends a single Re-Auth-Request to the PGW containing all provided
// Charging-Rule-Definition AVPs inside one Charging-Rule-Install group.
// Callers must build all rule definitions before calling this so that every
// bearer for a given AAR is installed in one Diameter transaction.
//
// The RAR asks the PCEF to confirm the resource allocation of the rules (TS
// 29.212 §4.5.2): "the PCRF shall provide the Event-Trigger AVP with the
// value SUCCESSFUL_RESOURCE_ALLOCATION (22) if the event trigger is not
// previously set. In addition the PCRF shall install the rules that need
// resource allocation confirmation by including the
// Resource-Allocation-Notification AVP with the value ENABLE_NOTIFICATION
// (0) within the corresponding Charging-Rule-Install AVP." triggers is the
// complete list of event triggers (§4.5.3), and chargingIDs asks for the
// charging identifier of the rules (§4.5.4.4).
//
// The rules in removed are removed by the same RAR. It returns a function that
// waits for the RAA.
func (h *Handlers) sendGxRAR(pgwPeer, pgwRealm, gxSessionID string, ruleDefs []*diam.AVP, removed []string, triggers []*diam.AVP, chargingIDs bool) (func() (*diam.Message, error), error) {
	conn, ok := h.peers.GetConn(pgwPeer)
	if !ok {
		return nil, fmt.Errorf("PGW peer %q not connected", pgwPeer)
	}

	msg := diam.NewRequest(cmdRAR, appIDGx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	msg.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(appIDGx))
	msg.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(reAuthRequestTypeAuthorizeOnly))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(pgwPeer))
	if pgwRealm != "" {
		msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(pgwRealm))
	}
	for _, a := range triggers {
		msg.AddAVP(a)
	}
	if len(removed) > 0 {
		msg.AddAVP(chargingRuleRemove(removed))
	}
	install := append(append([]*diam.AVP{}, ruleDefs...),
		diam.NewAVP(gx.AVPResourceAllocationNotification, avp.Vbit, Vendor3GPP, datatype.Enumerated(gx.ResourceAllocationNotificationEnable)))
	if chargingIDs {
		install = append(install, diam.NewAVP(gx.AVPChargingCorrelationIndicator, avp.Vbit, Vendor3GPP, datatype.Enumerated(gx.ChargingIdentifierRequired)))
	}
	msg.NewAVP(avpGxChargingRuleInstall, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: install})

	return h.send(conn, msg, gxSessionID)
}

// sendGxRARRemove sends a Re-Auth-Request to the PGW to remove dedicated bearer rules.
func (h *Handlers) sendGxRARRemove(pgwPeer, pgwRealm, gxSessionID string, ruleNames []string) error {
	conn, ok := h.peers.GetConn(pgwPeer)
	if !ok {
		return fmt.Errorf("PGW peer %q not connected", pgwPeer)
	}

	msg := diam.NewRequest(cmdRAR, appIDGx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(gxSessionID))
	msg.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(appIDGx))
	msg.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(reAuthRequestTypeAuthorizeOnly))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(pgwPeer))
	if pgwRealm != "" {
		msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(pgwRealm))
	}

	msg.AddAVP(chargingRuleRemove(ruleNames))

	_, err := msg.WriteTo(conn)
	return err
}

// chargingRuleRemove is the Charging-Rule-Remove AVP (TS 29.212 §5.3.3).
func chargingRuleRemove(names []string) *diam.AVP {
	avps := make([]*diam.AVP, 0, len(names))
	for _, name := range names {
		avps = append(avps, diam.NewAVP(avpGxChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(name)))
	}
	return diam.NewAVP(avpGxChargingRuleRemove, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: avps})
}

// extractSubscriberID returns the best subscriber identity string from the
// Subscription-Id AVP list. Priority: IMSI > E164/MSISDN > SIP-URI.
//
// For SIP-URI the local part is extracted (strip "sip:"/"tel:" and "@domain").
// A leading "+" is stripped from all types so that E.164 values stored without
// a country-code prefix (e.g. "3342012832") still match values sent as
// "+13342012832" after the caller normalises country codes separately.
func extractSubscriberID(ids []SubscriptionID) string {
	clean := func(s string) string {
		return strings.TrimPrefix(s, "+")
	}
	for _, id := range ids {
		if int(id.Type) == SubscriptionIDTypeIMSI {
			return clean(string(id.Data))
		}
	}
	for _, id := range ids {
		if int(id.Type) == SubscriptionIDTypeMSISDN {
			return clean(string(id.Data))
		}
	}
	for _, id := range ids {
		if int(id.Type) == SubscriptionIDTypeSIPURI {
			s := strings.TrimPrefix(string(id.Data), "sip:")
			s = strings.TrimPrefix(s, "tel:")
			if at := strings.IndexByte(s, '@'); at > 0 {
				s = s[:at]
			}
			return clean(s)
		}
	}
	if len(ids) > 0 {
		return clean(string(ids[0].Data))
	}
	return ""
}

// rxChargingRuleName names the Gx rule for one media component of one Rx
// session. The P-GW keys rules by name within a Gx session, so the name must
// be unique per Rx session: every P-CSCF Session-Id shares the same prefix
// (e.g. "pcscf.ims.mnc099…"), and a prefix-based name made each new Rx
// session modify the previous session's bearer instead of creating its own.
// A re-AAR on the same Rx session keeps the same name and updates its rule.
func rxChargingRuleName(sessionID string, mediaComponentNumber uint32) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return fmt.Sprintf("rx-%08x-%d", h.Sum32(), mediaComponentNumber)
}
