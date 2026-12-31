package pcf

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

type smPolicyContextData struct {
	Supi                    string          `json:"supi"`
	Gpsi                    string          `json:"gpsi,omitempty"`
	Dnn                     string          `json:"dnn"`
	PduSessionID            int             `json:"pduSessionId,omitempty"`
	PduSessionType          string          `json:"pduSessionType,omitempty"`
	NotificationURI         string          `json:"notificationUri,omitempty"`
	SliceInfo               json.RawMessage `json:"sliceInfo,omitempty"`
	ServingNetwork          json.RawMessage `json:"servingNetwork,omitempty"`
	SubsSessAmbr            *ambr           `json:"subsSessAmbr,omitempty"`
	SubsDefQos              *qos            `json:"subsDefQos,omitempty"`
	ChargingCharacteristics string          `json:"chargingCharacteristics,omitempty"`
	SuppFeat                string          `json:"suppFeat,omitempty"`
	// UE address, used to bind N5 app sessions (TS 29.513 §5.2).
	Ipv4Address       string `json:"ipv4Address,omitempty"`
	Ipv6AddressPrefix string `json:"ipv6AddressPrefix,omitempty"`
}

type smPolicyDecision struct {
	SessRules     map[string]sessionRule        `json:"sessRules,omitempty"`
	PccRules      map[string]pccRule            `json:"pccRules,omitempty"`
	QosDecs       map[string]qosDecision        `json:"qosDecs,omitempty"`
	ChgDecs       map[string]chargingDecs       `json:"chgDecs,omitempty"`
	TraffContDecs map[string]trafficControlData `json:"traffContDecs,omitempty"`
	SuppFeat      string                        `json:"suppFeat,omitempty"`
}

type sessionRule struct {
	SessRuleID   string `json:"sessRuleId"`
	AuthSessAmbr *ambr  `json:"authSessAmbr,omitempty"`
	DefQos       *qos   `json:"defQos,omitempty"`
}

type ambr struct {
	Uplink   string `json:"uplink"`
	Downlink string `json:"downlink"`
}

type qos struct {
	Var5qi *int32 `json:"5qi,omitempty"`
	Arp    *arp   `json:"arp,omitempty"`
}

type arp struct {
	PriorityLevel int32  `json:"priorityLevel"`
	PreemptCap    string `json:"preemptCap"`
	PreemptVuln   string `json:"preemptVuln"`
}

type qosDecision struct {
	QosID   string `json:"qosId"`
	Var5qi  *int32 `json:"5qi,omitempty"`
	MaxbrUl string `json:"maxbrUl,omitempty"`
	MaxbrDl string `json:"maxbrDl,omitempty"`
	GbrUl   string `json:"gbrUl,omitempty"`
	GbrDl   string `json:"gbrDl,omitempty"`
	Arp     *arp   `json:"arp,omitempty"`
}

type pccRule struct {
	PccRuleID  string   `json:"pccRuleId"`
	Precedence *int32   `json:"precedence,omitempty"`
	RefQosData []string `json:"refQosData,omitempty"`
	RefTcData  []string `json:"refTcData,omitempty"`
	RefChgData []string `json:"refChgData,omitempty"`
	FlowInfos  []flow   `json:"flowInfos,omitempty"`
}

// trafficControlData is TrafficControlData (TS 29.512 §5.6.2.10).
type trafficControlData struct {
	TcID       string `json:"tcId"`
	FlowStatus string `json:"flowStatus,omitempty"`
}

type flow struct {
	FlowDescription string `json:"flowDescription,omitempty"`
	FlowDirection   string `json:"flowDirection,omitempty"`
}

type chargingDecs struct {
	ChgID                   string `json:"chgId"`
	RatingGroup             *int32 `json:"ratingGroup,omitempty"`
	ChargingCharacteristics string `json:"chargingCharacteristics,omitempty"`
}

type smPolicyAssociation struct {
	ID          string
	seq         uint64 // order of creation
	ResourceURI string // absolute URI returned to the SMF in Location
	Context     smPolicyContextData
	Decision    smPolicyDecision
	Emergency   bool // on an Emergency DNN
}

// defaultSessRuleID names the session rule every decision has.
const defaultSessRuleID = "sess-default"

type smPolicyUpdateData struct {
	Supi                    *string          `json:"supi,omitempty"`
	Gpsi                    *string          `json:"gpsi,omitempty"`
	Dnn                     *string          `json:"dnn,omitempty"`
	PduSessionID            *int             `json:"pduSessionId,omitempty"`
	PduSessionType          *string          `json:"pduSessionType,omitempty"`
	NotificationURI         *string          `json:"notificationUri,omitempty"`
	SliceInfo               *json.RawMessage `json:"sliceInfo,omitempty"`
	ServingNetwork          *json.RawMessage `json:"servingNetwork,omitempty"`
	SubsSessAmbr            *ambr            `json:"subsSessAmbr,omitempty"`
	SubsDefQos              *qos             `json:"subsDefQos,omitempty"`
	ChargingCharacteristics *string          `json:"chargingCharacteristics,omitempty"`
	SuppFeat                *string          `json:"suppFeat,omitempty"`
	Ipv4Address             *string          `json:"ipv4Address,omitempty"`
	Ipv6AddressPrefix       *string          `json:"ipv6AddressPrefix,omitempty"`
	// RepPolicyCtrlReqTriggers are the policy control request triggers met.
	RepPolicyCtrlReqTriggers []string `json:"repPolicyCtrlReqTriggers,omitempty"`
}

func (s *Server) registerSMPolicyRoutes(r chi.Router) {
	const scope = "npcf-smpolicycontrol"
	sbi.MountAPI(r, s.log, "/npcf-smpolicycontrol/v1", "sm-policies/", []string{"GET", "POST"}, func(r chi.Router) {
		r.Post("/sm-policies", s.wrapOAuth(scope, s.handleSMPolicyCreate))
		r.Get("/sm-policies/{smPolicyId}", s.wrapOAuth(scope, s.handleSMPolicyGet))
		r.Post("/sm-policies/{smPolicyId}/update", s.wrapOAuth(scope, s.handleSMPolicyUpdate))
		r.Post("/sm-policies/{smPolicyId}/delete", s.wrapOAuth(scope, s.handleSMPolicyDelete))
	})
}

func (s *Server) handleSMPolicyCreate(w http.ResponseWriter, r *http.Request) {
	var in smPolicyContextData
	var body json.RawMessage
	var present struct {
		PduSessionID *int `json:"pduSessionId"` // 0 is a value (TS 29.571: 0 to 255)
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || json.Unmarshal(body, &in) != nil || json.Unmarshal(body, &present) != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", "the body is not SmPolicyContextData")
		return
	}
	// TS 29.512 table 5.6.2.3-1: these are mandatory.
	if !checkMandatory(w, []mandatoryIE{
		{"supi", in.Supi != ""},
		{"pduSessionId", present.PduSessionID != nil},
		{"pduSessionType", in.PduSessionType != ""},
		{"dnn", in.Dnn != ""},
		{"notificationUri", in.NotificationURI != ""},
		{"sliceInfo", len(in.SliceInfo) != 0 && string(in.SliceInfo) != "null"},
	}) {
		return
	}
	assoc, err := s.buildAssociation(r.Context(), in)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	location := absoluteAssociationURL(r, assoc.ID)
	assoc.ResourceURI = location
	s.assocMu.Lock()
	s.associations[assoc.ID] = assoc
	s.assocMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(assoc.Decision)
}

func (s *Server) handleSMPolicyGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "smPolicyId")
	assoc, ok := s.getAssociation(id)
	if !ok {
		policyNotFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.decisionWithAppRules(assoc))
}

func (s *Server) handleSMPolicyUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "smPolicyId")
	assoc, ok := s.getAssociation(id)
	if !ok {
		policyNotFound(w)
		return
	}
	nextContext, triggers, err := mergeSMPolicyContext(r.Body, assoc.Context)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", "the body is not SmPolicyUpdateContextData")
		return
	}
	if assoc.Emergency && slices.Contains(triggers, "RES_MO_RE") {
		// TS 29.512 §4.2.3.9.1: a request "for an IMS Emergency service with
		// the "repPolicyCtrlReqTriggers" attribute containing the "RES_MO_RE"
		// value (i.e. UE-initiated resource reservation) shall be rejected".
		writeProblem(w, http.StatusForbidden, "ERROR_TRAFFIC_MAPPING_INFO_REJECTED", "resource reservation by the UE on an emergency PDU session")
		return
	}
	refreshed, err := s.buildAssociation(r.Context(), nextContext)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	refreshed.ID, refreshed.seq = id, assoc.seq
	refreshed.ResourceURI = assoc.ResourceURI
	s.assocMu.Lock()
	s.associations[id] = refreshed
	s.assocMu.Unlock()
	// The decision rebuilt from the DB carries no N5 rules; keep them so the
	// SMF's view of the session matches ours.
	// TS 29.512 §4.2.4.2: the updated policies go "in the "200 OK"
	// response"; there is no notification beside it.
	decision := s.decisionWithAppRules(refreshed)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(decision)
}

func (s *Server) handleSMPolicyDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "smPolicyId")
	s.assocMu.Lock()
	_, ok := s.associations[id]
	delete(s.associations, id)
	s.assocMu.Unlock()
	if !ok {
		policyNotFound(w)
		return
	}
	// TS 29.512 §4.2.5.2: the SMF gets the "204 No Content" and nothing else.
	// {notificationUri}/terminate is for a termination that the PCF asks for,
	// and this Delete is what the SMF would answer it with (§4.2.3.3).
	//
	// The PDU session is gone, so are its N5 app sessions.
	s.terminateAppSessionsFor(id)
	w.WriteHeader(http.StatusNoContent)
}

type mandatoryIE struct {
	name    string
	present bool
}

// checkMandatory answers a request without one of its mandatory attributes
// (TS 29.500 table 5.2.7.2-1).
func checkMandatory(w http.ResponseWriter, ies []mandatoryIE) bool {
	var missing []string
	for _, ie := range ies {
		if !ie.present {
			missing = append(missing, "/"+ie.name)
		}
	}
	if missing != nil {
		writeProblem(w, http.StatusBadRequest, "MANDATORY_IE_MISSING", "missing", missing...)
	}
	return missing == nil
}

// policyNotFound is for a request on a policy association we do not have (TS
// 29.512 table 5.7.3-1, TS 29.507 table 5.7.3-1).
func policyNotFound(w http.ResponseWriter) {
	writeProblem(w, http.StatusNotFound, "POLICY_ASSOCIATION_NOT_FOUND", "")
}

// writePolicyError answers a request no policy can be made for. TS 29.512
// §4.2.2.2, §5.7.3: 400 USER_UNKNOWN for an unknown supi, 400
// ERROR_INITIAL_PARAMETERS when "subscriber information needed by the PCF for
// rule selection is ... not available", here the DNN's APN record.
func writePolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrUserUnknown):
		writeProblem(w, http.StatusBadRequest, "USER_UNKNOWN", "")
	case errors.Is(err, repository.ErrNotFound):
		writeProblem(w, http.StatusBadRequest, "ERROR_INITIAL_PARAMETERS", "no APN record for the DNN")
	default:
		writeProblem(w, http.StatusInternalServerError, "SYSTEM_FAILURE", "")
	}
}

func (s *Server) buildAssociation(ctx context.Context, in smPolicyContextData) (*smPolicyAssociation, error) {
	resolve := policy.ResolveSessionPolicy
	subsAmbr, subsQos := in.SubsSessAmbr, in.SubsDefQos
	emergency := s.isEmergencyDNN(in.Dnn)
	if emergency {
		// TS 29.512 §4.2.2.9: operator policy only, not the subscription.
		resolve = policy.ResolveEmergencyPolicy
		subsAmbr, subsQos = nil, nil
	}
	resolved, err := resolve(ctx, s.store, in.Supi, in.Dnn)
	if err != nil {
		return nil, err
	}
	decision := smPolicyDecision{
		SessRules: map[string]sessionRule{
			defaultSessRuleID: {
				SessRuleID:   defaultSessRuleID,
				AuthSessAmbr: chooseAMBR(subsAmbr, &ambr{Uplink: resolved.SessionAMBRUplink, Downlink: resolved.SessionAMBRDownlink}),
				DefQos: &qos{
					Var5qi: choose5QI(subsQos, resolved.DefaultQos5QI),
					Arp:    chooseARP(subsQos, resolved.DefaultARP, resolved.DefaultPreemptCap, resolved.DefaultPreemptVuln),
				},
			},
		},
		PccRules: make(map[string]pccRule),
		QosDecs:  make(map[string]qosDecision),
		ChgDecs:  make(map[string]chargingDecs),
		SuppFeat: in.SuppFeat,
	}
	for _, rule := range resolved.Rules {
		var flows []flow
		for _, ruleFlow := range rule.Flows {
			flows = append(flows, flow{
				FlowDescription: ruleFlow.Description,
				FlowDirection:   flowDirection(ruleFlow.Direction),
			})
		}
		if rule.QosReference != "" {
			decision.QosDecs[rule.QosReference] = qosDecision{
				QosID:   rule.QosReference,
				Var5qi:  int32ptr(int32(rule.FiveQI)),
				MaxbrUl: rule.MaxBRUplink,
				MaxbrDl: rule.MaxBRDownlink,
				GbrUl:   rule.GuaranteedBRUL,
				GbrDl:   rule.GuaranteedBRDL,
				Arp:     newARP(rule.ARP, rule.PreemptCap, rule.PreemptVuln),
			}
		}
		pcc := pccRule{
			PccRuleID:  rule.ID,
			Precedence: int32ptr(int32(rule.Precedence)),
		}
		if len(flows) > 0 {
			pcc.FlowInfos = flows
		}
		if rule.QosReference != "" {
			pcc.RefQosData = []string{rule.QosReference}
		}
		if rule.ChargingReference != "" {
			pcc.RefChgData = []string{rule.ChargingReference}
			decision.ChgDecs[rule.ChargingReference] = chargingDecision(rule.ChargingReference, rule.RatingGroup, resolved.ChargingCharacteristics)
		}
		decision.PccRules[rule.ID] = pcc
	}
	if emergency && len(decision.PccRules) == 0 {
		// "shall provision PCC Rules restricting the access to Emergency
		// Services" (§4.2.2.9).
		s.log.Warn("pcf: the emergency DNN has no charging rules: access is not restricted to emergency services", zap.String("dnn", in.Dnn))
	}
	return &smPolicyAssociation{
		Emergency: emergency,
		ID:        newContextID(),
		seq:       s.assocSeq.Add(1),
		Context:   in,
		Decision:  decision,
	}, nil
}

func (s *Server) getAssociation(id string) (*smPolicyAssociation, bool) {
	s.assocMu.RLock()
	defer s.assocMu.RUnlock()
	assoc, ok := s.associations[id]
	return assoc, ok
}

func int32ptr(v int32) *int32 { return &v }

func absoluteAssociationURL(r *http.Request, id string) string {
	return fmt.Sprintf("%s/npcf-smpolicycontrol/v1/sm-policies/%s", requestBaseURL(r), id)
}

// requestBaseURL is the scheme://authority the request was addressed to.
func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xf := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); xf != "" {
		scheme = xf
	}
	return scheme + "://" + r.Host
}

func chooseAMBR(in, fallback *ambr) *ambr {
	if in != nil && (in.Uplink != "" || in.Downlink != "") {
		return in
	}
	return fallback
}

func choose5QI(in *qos, fallback int) *int32 {
	if in != nil && in.Var5qi != nil {
		return in.Var5qi
	}
	return int32ptr(int32(fallback))
}

func chooseARP(in *qos, fallback int, fallbackCap, fallbackVuln *bool) *arp {
	if in != nil && in.Arp != nil {
		out := *in.Arp
		if out.PreemptCap == "" {
			out.PreemptCap = preemptCapFlag(fallbackCap)
		}
		if out.PreemptVuln == "" {
			out.PreemptVuln = preemptVulnFlag(fallbackVuln)
		}
		return &out
	}
	return newARP(fallback, fallbackCap, fallbackVuln)
}

func newARP(priority int, cap, vuln *bool) *arp {
	return &arp{
		PriorityLevel: int32(priority),
		PreemptCap:    preemptCapFlag(cap),
		PreemptVuln:   preemptVulnFlag(vuln),
	}
}

func preemptCapFlag(b *bool) string {
	if b != nil && *b {
		return "MAY_PREEMPT"
	}
	return "NOT_PREEMPT"
}

func preemptVulnFlag(b *bool) string {
	if b != nil && *b {
		return "PREEMPTABLE"
	}
	return "NOT_PREEMPTABLE"
}

func flowDirection(direction int) string {
	switch direction {
	case 1:
		return "DOWNLINK"
	case 2:
		return "UPLINK"
	case 3:
		return "BIDIRECTIONAL"
	default:
		return "BIDIRECTIONAL"
	}
}

func chargingDecision(chgID string, ratingGroup *int, chargingCharacteristics string) chargingDecs {
	decision := chargingDecs{
		ChgID:                   chgID,
		ChargingCharacteristics: chargingCharacteristics,
	}
	if ratingGroup != nil {
		rg := int32(*ratingGroup)
		decision.RatingGroup = &rg
	}
	return decision
}

func (s *Server) notifySMPolicy(ctx context.Context, target string, payload any) {
	s.sendCallback(ctx, target, payload, sbi.RequestOptions{
		// The callback in the OpenAPI file of TS 29.512.
		Callback: "Npcf_SMPolicyControl_SmPolicyUpdateNotification",
		// TS 29.500 §6.10.3.2: "should include at least the target NF type".
		// The Open5GS SCP (v2.8.0) answers 500 to a type without a service of
		// TS 29.510 table 6.1.6.3.11-1; this is the one of every SMF.
		TargetNFType:      "SMF",
		TargetServiceName: "nsmf-pdusession",
	})
}

// sendCallback POSTs a JSON notification to a callback URI (SMF or AF). The
// callback type in opts is made by the rule of TS 29.500 Annex B: the API name
// in the heading of Annex A.x of its specification, "_" and the name of the
// callback in the OpenAPI file.
func (s *Server) sendCallback(ctx context.Context, target string, payload any, opts sbi.RequestOptions) {
	if strings.TrimSpace(target) == "" {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		s.log.Warn("pcf: marshal notification failed", zap.String("target", target), zap.Error(err))
		return
	}
	opts.RequesterNFType, opts.RequesterNFInstanceID = "PCF", s.cfg.NFInstanceID
	req, err := s.sbiClient.NewRequestWithOptions(ctx, http.MethodPost, target, bytes.NewReader(raw), opts)
	if err != nil {
		s.log.Warn("pcf: build notification failed", zap.String("target", target), zap.Error(err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", sbi.FormatRequesterUserAgent("PCF", s.cfg.NFInstanceID))
	resp, err := s.sbiClient.Do(req)
	if err != nil {
		s.log.Warn("pcf: send notification failed", zap.String("target", target), zap.Error(err))
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.log.Warn("pcf: notification rejected", zap.String("target", target), zap.Int("status_code", resp.StatusCode))
	}
}

func notificationTarget(base, op string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return ""
	}
	return base + "/" + op
}

func mergeSMPolicyContext(body io.Reader, base smPolicyContextData) (smPolicyContextData, []string, error) {
	if body == nil {
		return base, nil, nil
	}
	var update smPolicyUpdateData
	if err := json.NewDecoder(body).Decode(&update); err != nil && err != io.EOF {
		return smPolicyContextData{}, nil, err
	}
	return applySMPolicyUpdate(base, update), update.RepPolicyCtrlReqTriggers, nil
}

func applySMPolicyUpdate(base smPolicyContextData, update smPolicyUpdateData) smPolicyContextData {
	out := base
	if update.Supi != nil {
		out.Supi = *update.Supi
	}
	if update.Gpsi != nil {
		out.Gpsi = *update.Gpsi
	}
	if update.Dnn != nil {
		out.Dnn = *update.Dnn
	}
	if update.PduSessionID != nil {
		out.PduSessionID = *update.PduSessionID
	}
	if update.PduSessionType != nil {
		out.PduSessionType = *update.PduSessionType
	}
	if update.NotificationURI != nil {
		out.NotificationURI = *update.NotificationURI
	}
	if update.SliceInfo != nil {
		out.SliceInfo = *update.SliceInfo
	}
	if update.ServingNetwork != nil {
		out.ServingNetwork = *update.ServingNetwork
	}
	if update.SubsSessAmbr != nil {
		out.SubsSessAmbr = update.SubsSessAmbr
	}
	if update.SubsDefQos != nil {
		out.SubsDefQos = update.SubsDefQos
	}
	if update.ChargingCharacteristics != nil {
		out.ChargingCharacteristics = *update.ChargingCharacteristics
	}
	if update.SuppFeat != nil {
		out.SuppFeat = *update.SuppFeat
	}
	if update.Ipv4Address != nil {
		out.Ipv4Address = *update.Ipv4Address
	}
	if update.Ipv6AddressPrefix != nil {
		out.Ipv6AddressPrefix = *update.Ipv6AddressPrefix
	}
	return out
}
