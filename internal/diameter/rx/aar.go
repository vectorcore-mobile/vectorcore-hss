package rx

import (
	"context"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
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
	if modification {
		gxSessionID, pgwPeer, pgwRealm = prev.gxSessionID, prev.pgwPeer, prev.pgwRealm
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
		gxSessionID, pgwPeer = *gxRec.PCRFSessionID, *gxRec.ServingPGWPeer
		if gxRec.ServingPGWRealm != nil {
			pgwRealm = *gxRec.ServingPGWRealm
		}
		h.log.Debug("rx: AAR bound to Gx session", zap.String("subscriber", identity),
			zap.String("binding", binding), zap.String("gx_session", gxSessionID),
			zap.String("apn", gxRec.APNName))
	}

	// Build one bearer rule per qualifying media component, then install all
	// of them in a single Gx RAR. Sending one RAR per rule would result in
	// multiple simultaneous requests on the same session, which many DRAs and
	// PGWs reject with DIAMETER_UNABLE_TO_DELIVER (3002).
	type bearerRule struct {
		name          string
		qci           uint32
		bwDL          uint32
		bwUL          uint32
		gbr           bool
		arpPriority   uint32
		precedence    uint32
		subComponents [][]string // per sub-component: list of Flow-Description strings
	}
	var rules []bearerRule
	for _, mc := range aar.MediaComponents {
		// AF signalling (the P-CSCF's SIP path) stays on the IMS APN's
		// default bearer with the APN's QCI/ARP. A rule with its own QoS
		// would not bind to that bearer and the P-GW would create a
		// dedicated bearer at IMS registration.
		if isSignallingComponent(mc) {
			continue
		}
		q, ok := policy.IMSMediaQoSFor(rxIMSMediaType(mc.MediaType))
		if !ok {
			continue
		}
		defaultBW := q.DefaultBW
		bwDL := uint32(mc.MaxRequestedBWDL)
		bwUL := uint32(mc.MaxRequestedBWUL)
		if bwDL == 0 {
			bwDL = uint32(mc.RRBandwidth) + uint32(mc.RSBandwidth)
		}
		if bwUL == 0 {
			bwUL = uint32(mc.RRBandwidth) + uint32(mc.RSBandwidth)
		}
		// Apply default bandwidth if the P-CSCF provided nothing.
		if bwDL == 0 {
			bwDL = defaultBW
		}
		if bwUL == 0 {
			bwUL = defaultBW
		}
		// Accept P-CSCF-requested bandwidth only if it is not higher than the default.
		if bwDL > defaultBW {
			bwDL = defaultBW
		}
		if bwUL > defaultBW {
			bwUL = defaultBW
		}
		var subComponents [][]string
		for _, sc := range mc.MediaSubComponents {
			var fds []string
			for _, fd := range sc.FlowDescriptions {
				if s := string(fd); s != "" {
					fds = append(fds, s)
				}
			}
			if len(fds) > 0 {
				subComponents = append(subComponents, fds)
			}
		}
		rules = append(rules, bearerRule{
			name:          rxChargingRuleName(sessionID, uint32(mc.MediaComponentNumber)),
			qci:           uint32(q.QCI),
			bwDL:          bwDL,
			bwUL:          bwUL,
			gbr:           q.GBR,
			arpPriority:   q.ARPPriority,
			precedence:    q.Precedence,
			subComponents: subComponents,
		})
	}

	var ruleNames []string
	if len(rules) > 0 {
		// Build the grouped Charging-Rule-Definition AVPs for a single RAR.
		// AVP ordering follows 3GPP TS 29.212 and PyHSS reference:
		//   Charging-Rule-Name → Flow-Information(s) → Flow-Status → QoS-Information → Precedence
		var ruleDefs []*diam.AVP
		for _, r := range rules {
			// Flow-Information: one AVP per flow description.
			var flowAVPs []*diam.AVP
			for _, sc := range r.subComponents {
				for _, fd := range sc {
					flowAVPs = append(flowAVPs, h.buildRxFlowInformation(fd))
				}
			}

			// QoS-Information for this bearer.
			// ARP Pre-Emption-Capability = DISABLED (1): voice/video bearers must not preempt.
			// ARP Pre-Emption-Vulnerability = ENABLED (0): these bearers may be preempted.
			qosAVPs := []*diam.AVP{
				diam.NewAVP(avpGxQoSClassIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(r.qci)),
				diam.NewAVP(avpGxAllocationRetentionPri, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: []*diam.AVP{
					diam.NewAVP(avpGxPriorityLevel, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.arpPriority)),
					diam.NewAVP(avpGxPreemptionCapability, avp.Vbit, Vendor3GPP, datatype.Enumerated(preemptionCapabilityDisabled)),
					diam.NewAVP(avpGxPreemptionVulnerability, avp.Vbit, Vendor3GPP, datatype.Enumerated(preemptionVulnerabilityEnabled)),
				}}),
				diam.NewAVP(avpMaxRequestedBWDL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwDL)),
				diam.NewAVP(avpMaxRequestedBWUL, avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.bwUL)),
			}
			if r.gbr {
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
				diam.NewAVP(avpGxFlowStatus, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(2)), // ENABLED
				diam.NewAVP(avpGxQoSInformation, avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: qosAVPs}),
				diam.NewAVP(avpGxPrecedence, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(r.precedence)),
			)

			ruleDefs = append(ruleDefs, diam.NewAVP(avpGxChargingRuleDefinition, avp.Mbit|avp.Vbit, Vendor3GPP,
				&diam.GroupedAVP{AVP: ruleAVPs},
			))
			ruleNames = append(ruleNames, r.name)
		}

		if err := h.sendGxRAR(pgwPeer, pgwRealm, gxSessionID, ruleDefs); err != nil {
			h.log.Error("rx: AAR Gx RAR failed", zap.String("subscriber", identity), zap.Error(err))
			ruleNames = nil
		} else {
			h.log.Debug("rx: AAR dedicated bearers installed",
				zap.String("subscriber", identity), zap.Strings("rules", ruleNames))
		}
	}

	// Store Rx session for cleanup on STR.
	h.mu.Lock()
	h.sessions[sessionID] = &rxSession{
		imsi:        identity,
		gxSessionID: gxSessionID,
		pgwPeer:     pgwPeer,
		pgwRealm:    pgwRealm,
		ruleNames:   ruleNames,
		afHost:      string(aar.OriginHost),
		afRealm:     string(aar.OriginRealm),
	}
	h.mu.Unlock()

	h.log.Debug("rx: AAR success", zap.String("subscriber", identity), zap.Int("rules", len(ruleNames)))
	ans := buildRxAnswer(msg, aar.SessionID, h.originHost, h.originRealm)
	if !modification {
		// The first answer of the Rx session (TS 29.214 §5.4.1).
		addNegotiatedFeatures(ans, offered)
	}
	return ans, nil
}

func (h *Handlers) buildRxFlowInformation(fd string) *diam.AVP {
	dir := detectFlowDirectionFromRxFlowDescription(fd)

	effectiveFD, rewritten := h.applyTFTHandling(fd)
	if rewritten {
		h.log.Debug("rx: TFT rewrite applied", zap.String("original", fd), zap.String("effective", effectiveFD))
	}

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
	} else if len(sess.ruleNames) > 0 {
		if err := h.sendGxRARRemove(sess.pgwPeer, sess.pgwRealm, sess.gxSessionID, sess.ruleNames); err != nil {
			h.log.Error("rx: STR Gx RAR remove failed",
				zap.String("session", sessionID), zap.Error(err))
		} else {
			h.log.Debug("rx: STR dedicated bearers removed",
				zap.String("imsi", sess.imsi), zap.Strings("rules", sess.ruleNames))
		}
	}

	h.log.Debug("rx: STR success", zap.String("session", sessionID))
	return buildRxAnswer(msg, str.SessionID, h.originHost, h.originRealm), nil
}

// sendGxRAR sends a single Re-Auth-Request to the PGW containing all provided
// Charging-Rule-Definition AVPs inside one Charging-Rule-Install group.
// Callers must build all rule definitions before calling this so that every
// bearer for a given AAR is installed in one Diameter transaction.
func (h *Handlers) sendGxRAR(pgwPeer, pgwRealm, gxSessionID string, ruleDefs []*diam.AVP) error {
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
	msg.NewAVP(avpGxChargingRuleInstall, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: ruleDefs})

	_, err := msg.WriteTo(conn)
	return err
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

	removeAVPs := make([]*diam.AVP, 0, len(ruleNames))
	for _, name := range ruleNames {
		removeAVPs = append(removeAVPs,
			diam.NewAVP(avpGxChargingRuleName, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString(name)),
		)
	}
	msg.NewAVP(avpGxChargingRuleRemove, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{AVP: removeAVPs})

	_, err := msg.WriteTo(conn)
	return err
}

// rxIMSMediaType maps an Rx Media-Type (TS 29.214 §5.3.19) to the shared
// IMS media type. An absent Media-Type unmarshals as AUDIO (0).
func rxIMSMediaType(mt datatype.Enumerated) policy.IMSMediaType {
	switch mt {
	case MediaTypeAudio:
		return policy.IMSMediaAudio
	case MediaTypeVideo:
		return policy.IMSMediaVideo
	case MediaTypeControl:
		return policy.IMSMediaControl
	default:
		return policy.IMSMediaOther
	}
}

// isSignallingComponent reports whether a media component describes AF
// signalling (see policy.IsIMSSignalling).
func isSignallingComponent(mc MediaComponentDescription) bool {
	usages := make([]policy.IMSFlowUsage, 0, len(mc.MediaSubComponents))
	for _, sc := range mc.MediaSubComponents {
		u := policy.IMSFlowUsageNoInfo
		if sc.FlowUsage != nil {
			switch *sc.FlowUsage {
			case FlowUsageRTCP:
				u = policy.IMSFlowUsageRTCP
			case FlowUsageAFSignalling:
				u = policy.IMSFlowUsageAFSignalling
			}
		}
		usages = append(usages, u)
	}
	return policy.IsIMSSignalling(rxIMSMediaType(mc.MediaType), usages)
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
