package pcf

// ampolicy.go — Npcf_AMPolicyControl handlers.
//
// POST   /npcf-am-policy-control/v1/policies              — create association
// GET    /npcf-am-policy-control/v1/policies/{polAssoId}  — read
// POST   /npcf-am-policy-control/v1/policies/{polAssoId}/update — update
// DELETE /npcf-am-policy-control/v1/policies/{polAssoId}  — terminate
//
// AMF calls Create during every UE registration. Open5GS AMF will time out
// (10 s) and reject with PAYLOAD_NOT_FORWARDED if this endpoint is absent.
// We return a minimal PolicyAssociation with no triggers or restrictions.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

type amPolicyAssociation struct {
	ID          string
	ResourceURI string
	Request     json.RawMessage
}

type amPolicyStore struct {
	mu   sync.RWMutex
	data map[string]*amPolicyAssociation
}

func newAMPolicyStore() *amPolicyStore {
	return &amPolicyStore{data: make(map[string]*amPolicyAssociation)}
}

func (s *Server) registerAMPolicyRoutes(r chi.Router) {
	const scope = "npcf-am-policy-control"
	sbi.MountAPI(r, s.log, "/npcf-am-policy-control/v1", "policies/", []string{"GET", "POST", "DELETE"}, func(r chi.Router) {
		r.Post("/policies", s.wrapOAuth(scope, s.handleAMPolicyCreate))
		r.Get("/policies/{polAssoId}", s.wrapOAuth(scope, s.handleAMPolicyGet))
		r.Post("/policies/{polAssoId}/update", s.wrapOAuth(scope, s.handleAMPolicyUpdate))
		r.Delete("/policies/{polAssoId}", s.wrapOAuth(scope, s.handleAMPolicyDelete))
	})
}

func (s *Server) handleAMPolicyCreate(w http.ResponseWriter, r *http.Request) {
	var body json.RawMessage
	var in struct {
		Supi            string  `json:"supi"`
		NotificationURI string  `json:"notificationUri"`
		SuppFeat        *string `json:"suppFeat"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil || json.Unmarshal(body, &in) != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", "the body is not PolicyAssociationRequest")
		return
	}
	// TS 29.507 OpenAPI, PolicyAssociationRequest: these are required.
	if !checkMandatory(w, []mandatoryIE{
		{"notificationUri", in.NotificationURI != ""},
		{"supi", in.Supi != ""},
		// Empty is no features (TS 29.571, SupportedFeatures: "^[A-Fa-f0-9]*$").
		// The Open5GS AMF sends that when the UE registers again.
		{"suppFeat", in.SuppFeat != nil},
	}) {
		return
	}
	// TS 29.507 §4.2.2.1: "if the user information received within the "supi"
	// attribute is unknown, the PCF shall reject the request" with 400
	// USER_UNKNOWN.
	if err := policy.CheckUser(r.Context(), s.store, in.Supi); err != nil {
		s.log.Warn("pcf: AM policy refused", zap.String("supi", in.Supi), zap.Error(err))
		writePolicyError(w, err)
		return
	}
	s.log.Info("pcf: AM policy create", zap.String("remote", r.RemoteAddr))

	id := newContextID()
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	location := fmt.Sprintf("%s://%s/npcf-am-policy-control/v1/policies/%s", scheme, r.Host, id)
	s.amPolicy.mu.Lock()
	s.amPolicy.data[id] = &amPolicyAssociation{ID: id, ResourceURI: location, Request: body}
	s.amPolicy.mu.Unlock()

	// Minimal PolicyAssociation — suppFeat is required by Open5GS OpenAPI parser.
	resp := map[string]interface{}{
		"request":  body,
		"suppFeat": "0",
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleAMPolicyGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "polAssoId")
	s.amPolicy.mu.RLock()
	assoc, ok := s.amPolicy.data[id]
	s.amPolicy.mu.RUnlock()
	if !ok {
		policyNotFound(w)
		return
	}
	resp := map[string]interface{}{"request": assoc.Request, "suppFeat": "0"}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleAMPolicyUpdate(w http.ResponseWriter, r *http.Request) {
	s.amPolicy.mu.RLock()
	assoc, ok := s.amPolicy.data[chi.URLParam(r, "polAssoId")]
	s.amPolicy.mu.RUnlock()
	if !ok {
		policyNotFound(w)
		return
	}
	var in map[string]json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeProblem(w, http.StatusBadRequest, "INVALID_MSG_FORMAT", "the body is not PolicyAssociationUpdateRequest")
		return
	}
	// The AMF sends an update on a change of location or RAT, which changes
	// nothing in our policy. TS 29.507 §4.2.3.1 NOTE 6: "A PolicyUpdate data
	// structure with only mandatory attribute(s) is included in the "200 OK"
	// response when the PCF decides not to update the policies." That is
	// resourceUri.
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"resourceUri": assoc.ResourceURI})
}

func (s *Server) handleAMPolicyDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "polAssoId")
	s.amPolicy.mu.Lock()
	_, ok := s.amPolicy.data[id]
	delete(s.amPolicy.data, id)
	s.amPolicy.mu.Unlock()
	if !ok {
		policyNotFound(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
