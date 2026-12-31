package pcf

// policyauth.go -- Npcf_PolicyAuthorization (N5, TS 29.514) for IMS.
//
// The P-CSCF (AF) creates an app session per registration and per call. It
// is bound to the UE's SM policy association by UE IP (+ DNN), and each
// call media component becomes a PCC rule (more when the gates of its flows
// differ) pushed to the SMF as a delta
// SmPolicyUpdateNotify: only the app session's rules, removed by sending
// them as null. Signalling components get no rule -- SIP rides the IMS
// PDU session's default QoS flow, configured on the APN/DNN.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

const appSessionsPath = "/npcf-policyauthorization/v1/app-sessions"

type appSessionContext struct {
	AscReqData  *appSessionContextReqData  `json:"ascReqData,omitempty"`
	AscRespData *appSessionContextRespData `json:"ascRespData,omitempty"`
}

type appSessionContextReqData struct {
	AfAppID       string                     `json:"afAppId,omitempty"`
	Dnn           string                     `json:"dnn,omitempty"`
	MedComponents map[string]*mediaComponent `json:"medComponents,omitempty"`
	EvSubsc       json.RawMessage            `json:"evSubsc,omitempty"`
	NotifURI      string                     `json:"notifUri"`
	ServUrn       string                     `json:"servUrn,omitempty"`
	SponStatus    string                     `json:"sponStatus,omitempty"`
	Supi          string                     `json:"supi,omitempty"`
	Gpsi          string                     `json:"gpsi,omitempty"`
	SuppFeat      string                     `json:"suppFeat"`
	UeIpv4        string                     `json:"ueIpv4,omitempty"`
	UeIpv6        string                     `json:"ueIpv6,omitempty"`
	UeMac         string                     `json:"ueMac,omitempty"`
}

type appSessionContextRespData struct {
	SuppFeat string `json:"suppFeat,omitempty"`
}

type mediaComponent struct {
	MedCompN    int                           `json:"medCompN"`
	MedType     string                        `json:"medType,omitempty"`
	Codecs      []string                      `json:"codecs,omitempty"`
	FStatus     string                        `json:"fStatus,omitempty"`
	MarBwDl     string                        `json:"marBwDl,omitempty"`
	MarBwUl     string                        `json:"marBwUl,omitempty"`
	RrBw        string                        `json:"rrBw,omitempty"`
	RsBw        string                        `json:"rsBw,omitempty"`
	MedSubComps map[string]*mediaSubComponent `json:"medSubComps,omitempty"`
}

type mediaSubComponent struct {
	FNum      int      `json:"fNum"`
	FDescs    []string `json:"fDescs,omitempty"`
	FStatus   string   `json:"fStatus,omitempty"`
	MarBwDl   string   `json:"marBwDl,omitempty"`
	MarBwUl   string   `json:"marBwUl,omitempty"`
	FlowUsage string   `json:"flowUsage,omitempty"`
}

type appSession struct {
	ID          string
	ResourceURI string
	SMPolicyID  string
	Req         appSessionContextReqData
	// Services is the media the rules are for: that of Req, or of all early
	// dialogues together while SeveralDialogues is set.
	Services map[string]*mediaService
	Rules    map[string]appRule // pccRuleId → rule
	// SuppFeat are the features negotiated at creation (TS 29.514 §5.8),
	// applying to every later operation on the session (TS 29.500 §6.6.2).
	SuppFeat string
	// SeveralDialogues: the last "sipForkInd" was SEVERAL_DIALOGUES
	// (TS 29.514 §4.2.3.16), until SINGLE_DIALOGUE or null.
	SeveralDialogues bool
}

type appRule struct {
	PCC pccRule
	QoS qosDecision
	TC  trafficControlData
}

// smPolicyDecisionDelta carries only the changed rules; a nil entry
// marshals as null, which tells the SMF to remove that rule.
type smPolicyDecisionDelta struct {
	PccRules      map[string]*pccRule            `json:"pccRules,omitempty"`
	QosDecs       map[string]*qosDecision        `json:"qosDecs,omitempty"`
	TraffContDecs map[string]*trafficControlData `json:"traffContDecs,omitempty"`
}

type smPolicyDeltaNotification struct {
	ResourceURI      string                 `json:"resourceUri"`
	SmPolicyDecision *smPolicyDecisionDelta `json:"smPolicyDecision"`
}

type afTerminationInfo struct {
	TermCause string `json:"termCause"`
	ResURI    string `json:"resUri"`
}

func (s *Server) registerPolicyAuthRoutes(r chi.Router) {
	const scope = "npcf-policyauthorization"
	sbi.MountAPI(r, s.log, "/npcf-policyauthorization/v1", "app-sessions/", []string{"GET", "POST", "PUT", "PATCH", "DELETE"}, func(r chi.Router) {
		r.Post("/app-sessions", s.wrapOAuth(scope, s.handleAppSessionCreate))
		r.Get("/app-sessions/{appSessionId}", s.wrapOAuth(scope, s.handleAppSessionGet))
		r.Patch("/app-sessions/{appSessionId}", s.wrapOAuth(scope, s.handleAppSessionPatch))
		r.Post("/app-sessions/{appSessionId}/delete", s.wrapOAuth(scope, s.handleAppSessionDelete))
	})
}

func (s *Server) handleAppSessionCreate(w http.ResponseWriter, r *http.Request) {
	var in appSessionContext
	var body json.RawMessage
	var present struct {
		AscReqData struct {
			SuppFeat *string `json:"suppFeat"` // empty is no features (TS 29.571)
		} `json:"ascReqData"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || json.Unmarshal(body, &in) != nil ||
		json.Unmarshal(body, &present) != nil || in.AscReqData == nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", "no ascReqData")
		return
	}
	req := *in.AscReqData
	switch {
	case strings.TrimSpace(req.NotifURI) == "":
		writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "notifUri", "/ascReqData/notifUri")
		return
	case present.AscReqData.SuppFeat == nil:
		writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "suppFeat", "/ascReqData/suppFeat")
		return
	case req.UeIpv4 == "" && req.UeIpv6 == "" && req.UeMac == "":
		// TS 29.514 §5.6.2.3 / OpenAPI AppSessionContextReqData: notifUri,
		// suppFeat and oneOf ueIpv4, ueIpv6, ueMac are required;
		// medComponents is optional ("O"). A UE known only by its MAC
		// (Ethernet PDU session) fails session binding below: this PCF
		// binds by IP address only.
		writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "ueIpv4, ueIpv6 or ueMac", "/ascReqData/ueIpv4", "/ascReqData/ueIpv6", "/ascReqData/ueMac")
		return
	}

	if refusedFilter(w, req.MedComponents) {
		return
	}

	id := newContextID()
	services, err := newMediaServices(req.MedComponents)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	dropRemoved(req.MedComponents)

	assoc := s.findSMPolicyForUE(req.UeIpv4, req.UeIpv6, req.Dnn)
	logFields := []zap.Field{zap.String("app_session", id), zap.String("ue_ipv4", req.UeIpv4),
		zap.String("ue_ipv6", req.UeIpv6), zap.String("dnn", req.Dnn)}
	if assoc == nil {
		// TS 29.514 §4.2.2.2: "If the PCF fails in executing session binding,
		// the PCF shall reject the Npcf_PolicyAuthorization_Create service
		// operation with an HTTP "500 Internal Server Error" response
		// including the "cause" attribute set to
		// "PDU_SESSION_NOT_AVAILABLE"". TS 29.513 §6.2 says the same. It
		// applies to a registration (signalling only) too.
		s.log.Warn("pcf: N5 app session rejected, no SM policy for UE", logFields...)
		writeProblem(w, http.StatusInternalServerError, "PDU_SESSION_NOT_AVAILABLE", "no SM policy association for the UE address")
		return
	}
	if assoc.Emergency && !emergencyURN(req.ServUrn) {
		// TS 29.514 §4.2.2.18: "When the new AF session context does not
		// indicate emergency traffic and the session binding function detects
		// that the binding is to a PDU session established to the Emergency
		// DNN, the PCF shall reject the HTTP POST request".
		s.log.Warn("pcf: N5 app session rejected, no emergency servUrn on an emergency PDU session", logFields...)
		writeProblem(w, http.StatusForbidden, "UNAUTHORIZED_NON_EMERGENCY_SESSION", "servUrn is not an emergency service URN")
		return
	}
	rules := buildAppRules(id, services, assoc.callARP())
	logFields = append(logFields, zap.Int("rules", len(rules)))

	sess := &appSession{
		ID:          id,
		ResourceURI: requestBaseURL(r) + appSessionsPath + "/" + id,
		Req:         req,
		Services:    services,
		Rules:       rules,
		SuppFeat:    negotiateFeatures(req.SuppFeat, paFeatures),
		SMPolicyID:  assoc.ID,
	}
	if !s.storeAppSession(sess, true) {
		// The PDU session ended in the meantime: as without a policy above.
		s.log.Warn("pcf: N5 app session rejected, the SM policy was just deleted", logFields...)
		writeProblem(w, http.StatusInternalServerError, "PDU_SESSION_NOT_AVAILABLE", "no SM policy association for the UE address")
		return
	}

	if len(rules) > 0 {
		s.notifyAppRules(r.Context(), assoc, nil, rules)
	}
	s.log.Info("pcf: N5 app session created", append(logFields, zap.String("sm_policy", sess.SMPolicyID))...)

	w.Header().Set("Location", sess.ResourceURI)
	writeAppSession(w, http.StatusCreated, sess)
}

func (s *Server) handleAppSessionGet(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.getAppSession(chi.URLParam(r, "appSessionId"))
	if !ok {
		writeProblem(w, http.StatusNotFound, "APPLICATION_SESSION_CONTEXT_NOT_FOUND", "")
		return
	}
	writeAppSession(w, http.StatusOK, sess)
}

func (s *Server) handleAppSessionPatch(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "appSessionId")
	cur, ok := s.getAppSession(id)
	if !ok {
		writeProblem(w, http.StatusNotFound, "APPLICATION_SESSION_CONTEXT_NOT_FOUND", "")
		return
	}
	next := *cur
	req, forking, several, err := patchReqData(cur.Req, r.Body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	next.Req = req
	// TS 29.514 §4.2.3.16, only "When the "IMS_SBI" feature is supported" (TS
	// 29.500 §6.6.2: such procedures "shall only be applied if the
	// corresponding feature is supported").
	if forking && featureSupported(next.SuppFeat, featIMSSBI) {
		next.SeveralDialogues = several
	}
	if refusedFilter(w, next.Req.MedComponents) {
		return
	}
	services, err := newMediaServices(next.Req.MedComponents)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", err.Error())
		return
	}
	if next.SeveralDialogues {
		// Annex B.3.1: the rules of every early dialogue together.
		services = mergeForked(cur.Services, services)
	}
	// Otherwise Annex B.3.2 ("SINGLE_DIALOGUE", or null at the final
	// answer): "update installed PCC Rules information and Authorized-QoS
	// information to match only the requirements of the service information
	// within this Npcf_PolicyAuthorization_Update", removing the rest at
	// once (notifyAppRules sends them as null). A component the merge patch
	// leaves out is unchanged, so it is part of that information.
	assoc, bound := s.getAssociation(next.SMPolicyID)
	if !bound {
		// The SM policy is being deleted: bind to the UE's new one, if any.
		assoc = s.findSMPolicyForUE(next.Req.UeIpv4, next.Req.UeIpv6, next.Req.Dnn)
		if assoc == nil {
			s.log.Warn("pcf: N5 app session update rejected, no SM policy for UE",
				zap.String("app_session", id), zap.String("ue_ipv4", next.Req.UeIpv4))
			writeProblem(w, http.StatusInternalServerError, "PDU_SESSION_NOT_AVAILABLE", "no SM policy association for the UE address")
			return
		}
		next.SMPolicyID = assoc.ID
	}
	rules := buildAppRules(id, services, assoc.callARP())
	next.Services, next.Rules = services, rules
	dropRemoved(next.Req.MedComponents)

	if !s.storeAppSession(&next, false) {
		// Deleted in the meantime, by the AF or with its PDU session: TS
		// 29.514 table 5.7.3-1, "the specified Individual Application Session
		// Context does not exist".
		writeProblem(w, http.StatusNotFound, "APPLICATION_SESSION_CONTEXT_NOT_FOUND", "")
		return
	}

	old := cur.Rules
	if !bound {
		old = nil // the SMF never got the old rules on this session
	}
	s.notifyAppRules(r.Context(), assoc, old, rules)
	s.log.Info("pcf: N5 app session updated", zap.String("app_session", id),
		zap.String("sm_policy", next.SMPolicyID), zap.Int("rules", len(rules)))
	writeAppSession(w, http.StatusOK, &next)
}

func (s *Server) handleAppSessionDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "appSessionId")
	s.appMu.Lock()
	sess, ok := s.appSessions[id]
	delete(s.appSessions, id)
	s.appMu.Unlock()
	if !ok {
		writeProblem(w, http.StatusNotFound, "APPLICATION_SESSION_CONTEXT_NOT_FOUND", "")
		return
	}
	if assoc, bound := s.getAssociation(sess.SMPolicyID); bound && len(sess.Rules) > 0 {
		s.notifyAppRules(r.Context(), assoc, sess.Rules, nil)
	}
	s.log.Info("pcf: N5 app session deleted", zap.String("app_session", id),
		zap.String("sm_policy", sess.SMPolicyID), zap.Int("rules_removed", len(sess.Rules)))
	w.WriteHeader(http.StatusNoContent)
}

// notifyAppRules tells the SMF about the difference between an app session's
// old and new rules: changed or added ones in full, dropped ones as null. The
// app session must have the new rules already.
func (s *Server) notifyAppRules(ctx context.Context, assoc *smPolicyAssociation, old, cur map[string]appRule) {
	var changed []string
	for id, r := range cur {
		if prev, ok := old[id]; !ok || !reflect.DeepEqual(prev, r) {
			changed = append(changed, id)
		}
	}
	for id := range old {
		if _, ok := cur[id]; !ok {
			changed = append(changed, id)
		}
	}
	s.updateSMF(ctx, assoc.ID, changed)
}

// terminateAppSessionsFor drops the app sessions bound to an SM policy
// association that was deleted, telling each AF (TS 29.514 §4.2.5.3).
func (s *Server) terminateAppSessionsFor(smPolicyID string) {
	var gone []*appSession
	s.appMu.Lock()
	for id, sess := range s.appSessions {
		if sess.SMPolicyID == smPolicyID {
			gone = append(gone, sess)
			delete(s.appSessions, id)
		}
	}
	s.appMu.Unlock()
	for _, sess := range gone {
		go s.terminateAppSession(sess)
		s.log.Info("pcf: N5 app session terminated with its PDU session",
			zap.String("app_session", sess.ID), zap.String("sm_policy", smPolicyID))
	}
}

// How long the PCF waits for the answer to one termination request.
const terminateTimeout = 5 * time.Second

// terminateAppSession asks the AF of an app session that is already deleted
// here to end it: TS 29.514 §4.2.5.3, "the PCF shall invoke the
// Npcf_PolicyAuthorization_Notify service operation". That clause has no
// retry; TS 29.500 §5.2.8: "The number of retry shall be limited". The times
// are those of the SM policy updates (operator's choice). A repeated request
// does no harm if only the answer was lost: the AF still has the session and
// ends it, or answers 404.
func (s *Server) terminateAppSession(sess *appSession) {
	log := s.log.With(zap.String("app_session", sess.ID))
	for retries := 0; ; retries++ {
		ctx, cancel := context.WithTimeout(context.Background(), terminateTimeout)
		a := s.sendCallback(ctx, notificationTarget(sess.Req.NotifURI, "terminate"), afTerminationInfo{
			TermCause: "PDU_SESSION_TERMINATION",
			ResURI:    sess.ResourceURI,
		}, sbi.RequestOptions{
			// The callback in the OpenAPI file of TS 29.514. No target NF
			// type: TS 29.500 §6.10.3.2 wants it "if available", but the
			// consumer may be an AF, a P-CSCF, an NEF or another NF and
			// does not say which.
			Callback: "Npcf_PolicyAuthorization_terminationRequest",
		})
		cancel()
		switch {
		case a.ok():
			if retries > 0 {
				log.Info("pcf: the AF has the N5 termination now", zap.Int("retries", retries))
			}
			return
		case a.status == http.StatusNotFound:
			// The AF does not have the session (any more), so there is
			// nothing left to end. sendCallback logged the cause: it can
			// also be a wrong notifUri.
			log.Info("pcf: the AF does not know the N5 app session", zap.Int("retries", retries))
			return
		case a.next() != updateRetry, a.status == http.StatusBadRequest, retries >= len(s.smRetries):
			// TS 29.500 §5.2.7.3, 4xx: "make correction before resending.
			// Otherwise, stop". PENDING_TRANSACTION, a 400 that next()
			// repeats, is for policy associations only (TS 29.513 §9.2).
			log.Warn("pcf: N5 termination given up, the AF may still have the app session",
				zap.Int("status_code", a.status), zap.Int("retries", retries))
			return
		}
		wait := s.smRetries[retries]
		if a.retryAfter > 0 {
			wait = min(a.retryAfter, maxRetryAfter)
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-s.stopped:
			t.Stop()
			log.Warn("pcf: N5 termination given up at the shutdown, the AF may still have the app session",
				zap.Int("retries", retries))
			return
		}
	}
}

// decisionWithAppRules returns the association's decision plus the rules
// of the N5 app sessions bound to it.
func (s *Server) decisionWithAppRules(assoc *smPolicyAssociation) smPolicyDecision {
	out := assoc.Decision
	out.PccRules = make(map[string]pccRule, len(assoc.Decision.PccRules))
	out.QosDecs = make(map[string]qosDecision, len(assoc.Decision.QosDecs))
	out.TraffContDecs = make(map[string]trafficControlData)
	for k, v := range assoc.Decision.PccRules {
		out.PccRules[k] = v
	}
	for k, v := range assoc.Decision.QosDecs {
		out.QosDecs[k] = v
	}
	s.appMu.Lock()
	defer s.appMu.Unlock()
	for _, sess := range s.appSessions {
		if sess.SMPolicyID != assoc.ID {
			continue
		}
		for id, r := range sess.Rules {
			out.PccRules[id] = r.PCC
			out.QosDecs[r.QoS.QosID] = r.QoS
			out.TraffContDecs[r.TC.TcID] = r.TC
		}
	}
	return out
}

// findSMPolicyForUE finds the SM policy association of the PDU session
// holding the UE address. dnn narrows the match when both sides carry one.
// The newest association wins if a stale one has the same address.
func (s *Server) findSMPolicyForUE(ueIPv4, ueIPv6, dnn string) *smPolicyAssociation {
	var v6 netip.Addr
	if ueIPv6 != "" {
		v6, _ = netip.ParseAddr(ueIPv6)
	}
	s.assocMu.RLock()
	defer s.assocMu.RUnlock()
	var best *smPolicyAssociation
	for _, a := range s.associations {
		if dnn != "" && a.Context.Dnn != "" && !sameDNN(dnn, a.Context.Dnn) {
			continue
		}
		match := ueIPv4 != "" && a.Context.Ipv4Address == ueIPv4
		if !match && v6.IsValid() && a.Context.Ipv6AddressPrefix != "" {
			if p, err := netip.ParsePrefix(a.Context.Ipv6AddressPrefix); err == nil && p.Contains(v6) {
				match = true
			}
		}
		if !match {
			continue
		}
		if best == nil || a.seq > best.seq {
			best = a
		}
	}
	return best
}

// sameDNN compares DNNs by network identifier, so "ims" matches
// "ims.mnc001.mcc001.gprs".
func sameDNN(a, b string) bool {
	label := func(s string) string {
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
		return strings.ToLower(s)
	}
	return label(a) == label(b)
}

// refusedFilter answers a request whose flow descriptions break a
// restriction. TS 29.514 §5.7.3: 400 FILTER_RESTRICTIONS, "the IP flow
// descriptions cannot be handled by the PCF because the restrictions defined
// in clause 5.3.8 of 3GPP TS 29.214 are not observed", for POST and PATCH.
func refusedFilter(w http.ResponseWriter, comps map[string]*mediaComponent) bool {
	for key, mc := range comps {
		if mc == nil {
			continue
		}
		for k, sc := range mc.MedSubComps {
			if sc == nil {
				continue
			}
			for _, fd := range sc.FDescs {
				if r := policy.FilterRestriction(fd); r != "" {
					writeProblem(w, http.StatusBadRequest, "FILTER_RESTRICTIONS",
						fmt.Sprintf("medComponents.%s.medSubComps.%s: %q: %s", key, k, fd, r))
					return true
				}
			}
		}
	}
	return false
}

// n5FlowToPCC converts an AF flow description to a PCC flow (TS 29.512):
// "permit out" is the downlink filter as is; "permit in … from A to B" is
// the uplink filter rewritten as "permit out … from B to A", as the
// Open5GS PCF does.
func n5FlowToPCC(fd string) (flow, error) {
	fd = strings.TrimSpace(fd)
	if strings.HasPrefix(fd, "permit out ") {
		return flow{FlowDescription: fd, FlowDirection: "DOWNLINK"}, nil
	}
	rest, ok := strings.CutPrefix(fd, "permit in ")
	if !ok {
		return flow{}, fmt.Errorf("flow description %q: want \"permit in|out ...\"", fd)
	}
	proto, ends, ok := strings.Cut(rest, " from ")
	if !ok {
		return flow{}, fmt.Errorf("flow description %q: missing \"from\"", fd)
	}
	src, dst, ok := strings.Cut(ends, " to ")
	if !ok {
		return flow{}, fmt.Errorf("flow description %q: missing \"to\"", fd)
	}
	return flow{
		FlowDescription: "permit out " + proto + " from " + dst + " to " + src,
		FlowDirection:   "UPLINK",
	}, nil
}

func n5IMSMediaType(medType string) policy.IMSMediaType {
	switch strings.ToUpper(medType) {
	case "AUDIO":
		return policy.IMSMediaAudio
	case "VIDEO":
		return policy.IMSMediaVideo
	case "CONTROL":
		return policy.IMSMediaControl
	default:
		return policy.IMSMediaOther
	}
}

func n5FlowUsage(u string) policy.IMSFlowUsage {
	switch strings.ToUpper(u) {
	case "RTCP":
		return policy.IMSFlowUsageRTCP
	case "AF_SIGNALLING":
		return policy.IMSFlowUsageAFSignalling
	default:
		return policy.IMSFlowUsageNoInfo
	}
}

// storeAppSession stores a new or a changed app session. It does not if the SM
// policy is gone, or if a changed session was deleted since it was read: that
// would bring it back, and nothing would end it any more.
//
// handleSMPolicyDelete deletes the policy first and then, with appMu, the app
// sessions bound to it. So with the checks under appMu a stored session is
// always found there, and its AF told (TS 29.514 §4.2.5.3). A changed one that
// is not stored here stays as it was, for the deletion of its own policy.
func (s *Server) storeAppSession(sess *appSession, isNew bool) bool {
	s.appMu.Lock()
	defer s.appMu.Unlock()
	if _, ok := s.appSessions[sess.ID]; !ok && !isNew {
		return false
	}
	if _, ok := s.getAssociation(sess.SMPolicyID); !ok {
		return false
	}
	s.appSessions[sess.ID] = sess
	return true
}

func (s *Server) getAppSession(id string) (*appSession, bool) {
	s.appMu.Lock()
	defer s.appMu.Unlock()
	sess, ok := s.appSessions[id]
	return sess, ok
}

func writeAppSession(w http.ResponseWriter, status int, sess *appSession) {
	req := sess.Req
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(appSessionContext{
		AscReqData: &req,
		// TS 29.514 §5.8: "The PCF shall indicate the supported features
		// in the HTTP response confirming the creation".
		AscRespData: &appSessionContextRespData{SuppFeat: sessionFeatures(sess)},
	})
}

func sessionFeatures(sess *appSession) string {
	if sess.SuppFeat == "" {
		return "0"
	}
	return sess.SuppFeat
}

// writeProblem answers with the ProblemDetails of TS 29.571. params are the
// attributes at fault, as JSON Pointers: TS 29.500 table 5.2.7.2-1 NOTE 1:
// "invalidParams" "shall be included [...] indicating unsupported, missing or
// incorrect IE(s)".
func writeProblem(w http.ResponseWriter, status int, cause, detail string, params ...string) {
	type invalidParam struct {
		Param string `json:"param"`
	}
	p := struct {
		Title         string         `json:"title"`
		Status        int            `json:"status"`
		Detail        string         `json:"detail,omitempty"`
		Cause         string         `json:"cause"`
		InvalidParams []invalidParam `json:"invalidParams,omitempty"`
	}{Title: http.StatusText(status), Status: status, Detail: detail, Cause: cause}
	for _, name := range params {
		p.InvalidParams = append(p.InvalidParams, invalidParam{name})
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(p)
}
