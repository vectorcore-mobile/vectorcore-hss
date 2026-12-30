package udm

// uecm.go — Nudm_UEContextManagement handlers.
//
// PUT    /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF registers/updates
// PATCH  /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF partial update
// DELETE /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF deregisters
// GET    /nudm-uecm/v1/{supi}/registrations                     — read all registrations
// PUT    /nudm-uecm/v1/{supi}/registrations/smf-registrations/{pduSessionId}
// DELETE /nudm-uecm/v1/{supi}/registrations/smf-registrations/{pduSessionId}

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// ── AMF 3GPP access registration ─────────────────────────────────────────────

type amfRegistration struct {
	AMFInstanceID    string `json:"amfInstanceId"`
	GUAMI            *guami `json:"guami,omitempty"`
	RATType          string `json:"ratType,omitempty"`
	IMSVoPS3GPP      bool   `json:"imsVoPs3gpp,omitempty"`
	DeregCallbackURI string `json:"deregCallbackUri,omitempty"`
	PEI              string `json:"pei,omitempty"`
}

type guami struct {
	PLMNId plmnID `json:"plmnId"`
	AMFId  string `json:"amfId"`
}

type plmnID struct {
	MCC string `json:"mcc"`
	MNC string `json:"mnc"`
}

func (s *Server) handleAMFRegistrationPut(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}

	var reg amfRegistration
	if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
		badBody(w)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	ts := time.Now().UTC()
	amfAddr := reg.AMFInstanceID
	if reg.GUAMI != nil {
		amfAddr = reg.GUAMI.PLMNId.MCC + "-" + reg.GUAMI.PLMNId.MNC + "-" + reg.GUAMI.AMFId
	}
	err = s.store.UpdateServingAMF(ctx, imsi, &repository.ServingAMFUpdate{
		ServingAMF:    &amfAddr,
		AMFInstanceID: &reg.AMFInstanceID,
		Timestamp:     &ts,
	})
	// TS 29.503 table 6.2.7.3-1: 404 USER_NOT_FOUND.
	if err == repository.ErrNotFound {
		userNotFound(w)
		return
	}
	if err != nil {
		s.log.Error("udm: amf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	s.maybeRecordPEI(ctx, imsi, reg.PEI, metaFields)

	s.log.Info("udm: AMF registered", append(metaFields, zap.String("imsi", imsi), zap.String("amf", amfAddr))...)
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleAMFRegistrationPatch(w http.ResponseWriter, r *http.Request) {
	// Treat PATCH same as PUT for context update.
	s.handleAMFRegistrationPut(w, r)
}

func (s *Server) handleAMFRegistrationDelete(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	_ = s.store.UpdateServingAMF(ctx, imsi, &repository.ServingAMFUpdate{
		ServingAMF:    nil,
		AMFInstanceID: nil,
		Timestamp:     nil,
	})

	s.log.Info("udm: AMF deregistered", append(metaFields, zap.String("imsi", imsi))...)
	w.WriteHeader(http.StatusNoContent)
}

// ── GET /registrations ───────────────────────────────────────────────────────

type registrations struct {
	AMF3GPPAccess *amfRegistrationResp     `json:"amf3GppAccessRegistration,omitempty"`
	PDUSessions   []pduSessionRegistration `json:"smfRegistrations,omitempty"`
}

type amfRegistrationResp struct {
	AMFInstanceID string `json:"amfInstanceId"`
}

type pduSessionRegistration struct {
	SMFInstanceID string `json:"smfInstanceId"`
	PDUSessionID  int    `json:"pduSessionId"`
	DNN           string `json:"dnn,omitempty"`
	SNSSAI        string `json:"singleNssai,omitempty"`
}

func (s *Server) handleGetRegistrations(w http.ResponseWriter, r *http.Request) {
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	sub, err := s.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		userNotFound(w)
		return
	}
	if err != nil {
		systemFailure(w)
		return
	}

	resp := registrations{}
	if sub.ServingAMFInstanceID != nil && *sub.ServingAMFInstanceID != "" {
		resp.AMF3GPPAccess = &amfRegistrationResp{AMFInstanceID: *sub.ServingAMFInstanceID}
	}

	sessions, _ := s.store.ListServingPDUSessions(ctx, imsi)
	for _, sess := range sessions {
		resp.PDUSessions = append(resp.PDUSessions, pduSessionRegistration{
			SMFInstanceID: sess.SMFInstanceID,
			PDUSessionID:  sess.PDUSessionID,
			DNN:           sess.DNN,
			SNSSAI:        sess.SNSSAI,
		})
	}

	jsonOK(w, resp)
}

// ── SMF PDU session registration ─────────────────────────────────────────────

type smfPDURegistration struct {
	SMFInstanceID string          `json:"smfInstanceId"`
	SMFSetID      string          `json:"smfSetId,omitempty"`
	DNN           string          `json:"dnn,omitempty"`
	SingleNSSAI   json.RawMessage `json:"singleNssai,omitempty"`
	PLMNId        json.RawMessage `json:"plmnId,omitempty"`
}

func (s *Server) handleSMFRegistrationPut(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}
	pduSessionIDStr := chi.URLParam(r, "pduSessionId")
	pduSessionID, err := strconv.Atoi(pduSessionIDStr)
	if err != nil {
		badParam(w, causeMandatoryIEIncorrect, "{pduSessionId}", "not a number")
		return
	}

	var reg smfPDURegistration
	if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
		badBody(w)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// TS 29.503 table 6.2.7.3-1: 404 USER_NOT_FOUND.
	if _, err := s.store.GetSubscriberByIMSI(ctx, imsi); err == repository.ErrNotFound {
		userNotFound(w)
		return
	} else if err != nil {
		s.log.Error("udm: smf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	rec := &models.ServingPDUSession{
		IMSI:          imsi,
		PDUSessionID:  pduSessionID,
		SMFInstanceID: reg.SMFInstanceID,
		SMFSetID:      reg.SMFSetID,
		DNN:           reg.DNN,
		SNSSAI:        canonicalJSON(reg.SingleNSSAI),
		PLMNIDStr:     canonicalPLMN(reg.PLMNId),
	}
	if err := s.store.UpsertServingPDUSession(ctx, rec); err != nil {
		s.log.Error("udm: smf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	s.log.Info("udm: SMF PDU session registered", append(metaFields,
		zap.String("imsi", imsi),
		zap.Int("pdu_session_id", pduSessionID),
		zap.String("smf", reg.SMFInstanceID),
	)...)
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleSMFRegistrationDelete(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}
	pduSessionID, err := strconv.Atoi(chi.URLParam(r, "pduSessionId"))
	if err != nil {
		badParam(w, causeMandatoryIEIncorrect, "{pduSessionId}", "not a number")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	_ = s.store.DeleteServingPDUSession(ctx, imsi, pduSessionID)
	s.log.Info("udm: SMF PDU session deregistered", append(metaFields,
		zap.String("imsi", imsi),
		zap.Int("pdu_session_id", pduSessionID),
	)...)
	w.WriteHeader(http.StatusNoContent)
}

func canonicalJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

func canonicalPLMN(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var plmn struct {
		MCC string `json:"mcc"`
		MNC string `json:"mnc"`
	}
	if err := json.Unmarshal(raw, &plmn); err == nil && (plmn.MCC != "" || plmn.MNC != "") {
		if plmn.MCC != "" && plmn.MNC != "" {
			return plmn.MCC + "-" + plmn.MNC
		}
		if plmn.MCC != "" {
			return plmn.MCC
		}
		return plmn.MNC
	}
	return canonicalJSON(raw)
}

func (s *Server) maybeRecordPEI(ctx context.Context, imsi, pei string, metaFields []zap.Field) {
	if !s.eirIMSIIMEILog {
		return
	}
	imei := normalizePEI(pei)
	if imsi == "" || imei == "" {
		return
	}

	status, err := s.checkEIR(ctx, imei, imsi)
	if err != nil {
		s.log.Warn("udm: pei EIR check failed", append(metaFields,
			zap.String("imsi", imsi),
			zap.String("pei", pei),
			zap.Error(err),
		)...)
		status = s.eirNoMatchResp
	}

	devMake, devModel := "", ""
	if s.tac != nil {
		if make, model, found := s.tac.Lookup(imei); found {
			devMake, devModel = make, model
		} else {
			devMake, devModel = "Unknown", "Unknown"
		}
	}

	if err := s.store.UpsertIMSIIMEIHistory(ctx, imsi, imei, devMake, devModel, status); err != nil {
		s.log.Warn("udm: pei history write failed", append(metaFields,
			zap.String("imsi", imsi),
			zap.String("pei", pei),
			zap.Error(err),
		)...)
	}
}

func (s *Server) checkEIR(ctx context.Context, imei, imsi string) (int, error) {
	var entries []models.EIR
	if err := s.store.ListEIR(ctx, &entries); err != nil {
		return s.eirNoMatchResp, err
	}

	for _, e := range entries {
		eIMEI := ""
		eIMSI := ""
		if e.IMEI != nil {
			eIMEI = *e.IMEI
		}
		if e.IMSI != nil {
			eIMSI = *e.IMSI
		}

		matched := false
		if e.RegexMode == 1 {
			if eIMEI != "" && imei != "" {
				if ok, _ := regexp.MatchString(eIMEI, imei); ok {
					matched = true
				}
			}
		} else {
			imeiMatch := eIMEI == "" || eIMEI == imei
			imsiMatch := eIMSI == "" || eIMSI == imsi
			matched = imeiMatch && imsiMatch && (eIMEI != "" || eIMSI != "")
		}

		if matched {
			return e.MatchResponseCode, nil
		}
	}

	return s.eirNoMatchResp, nil
}

func normalizePEI(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}

	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "imeisv-"):
		raw = raw[len("imeisv-"):]
	case strings.HasPrefix(lower, "imei-"):
		raw = raw[len("imei-"):]
	case strings.HasPrefix(lower, "pei-"):
		raw = raw[len("pei-"):]
	}

	var digits strings.Builder
	digits.Grow(len(raw))
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}

	if digits.Len() < 14 {
		return ""
	}
	return digits.String()
}
