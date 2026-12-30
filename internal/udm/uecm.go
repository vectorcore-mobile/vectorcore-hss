package udm

// uecm.go — Nudm_UEContextManagement handlers.
//
// PUT    /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF registers/updates
// PATCH  /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF purge or partial update
// DELETE /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access    — AMF deregisters
// GET    /nudm-uecm/v1/{supi}/registrations                     — read all registrations
// PUT    /nudm-uecm/v1/{supi}/registrations/smf-registrations/{pduSessionId}
// DELETE /nudm-uecm/v1/{supi}/registrations/smf-registrations/{pduSessionId}

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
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

// maxRegistrationBody limits the body of a registration.
const maxRegistrationBody = 64 << 10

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

// amfIDPattern is AmfId of TS 29.571: AMF Region ID (8 bits), AMF Set ID (10
// bits) and AMF Pointer (6 bits).
var amfIDPattern = regexp.MustCompile(`^[A-Fa-f0-9]{6}$`)

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (g *guami) String() string { return g.PLMNId.MCC + "-" + g.PLMNId.MNC + "-" + g.AMFId }

// sameAMFSet compares the GUAMI with a stored one (String). TS 29.503 table
// 6.2.6.2.7-1: "If the MCC, MNC, AMF Region ID and AMF Set ID within the guami
// do not match the stored value, the modification request shall be rejected";
// the AMF Pointer does not count.
func (g *guami) sameAMFSet(stored string) bool {
	p := strings.Split(stored, "-")
	if len(p) != 3 || p[0] != g.PLMNId.MCC || p[1] != g.PLMNId.MNC {
		return false
	}
	a, errA := strconv.ParseUint(p[2], 16, 24)
	b, errB := strconv.ParseUint(g.AMFId, 16, 24)
	return errA == nil && errB == nil && a>>6 == b>>6
}

// checkMembers writes the answer for the first of the mandatory members that is
// missing.
func checkMembers(w http.ResponseWriter, members map[string]json.RawMessage, names ...string) bool {
	for _, name := range names {
		if raw := members[name]; raw == nil || string(raw) == "null" || string(raw) == `""` {
			badParam(w, causeMandatoryIEMissing, "/"+name, "missing")
			return false
		}
	}
	return true
}

// checkGUAMI writes the answer for a GUAMI that is missing or not one. It is
// mandatory in both bodies (TS 29.503 tables 6.2.6.2.2-1 and 6.2.6.2.7-1).
func checkGUAMI(w http.ResponseWriter, g *guami) bool {
	switch {
	case g == nil:
		badParam(w, causeMandatoryIEMissing, "/guami", "missing")
	case g.PLMNId.MCC == "" || g.PLMNId.MNC == "" || !amfIDPattern.MatchString(g.AMFId):
		badParam(w, causeMandatoryIEIncorrect, "/guami", "not a GUAMI")
	default:
		return true
	}
	return false
}

// readRegistration decodes the body into v and returns its members, for the
// answer.
func readRegistration(w http.ResponseWriter, r *http.Request, v any) (map[string]json.RawMessage, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRegistrationBody))
	if err != nil {
		badBody(w)
		return nil, false
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(raw, &members) != nil || members == nil || json.Unmarshal(raw, v) != nil {
		badBody(w)
		return nil, false
	}
	return members, true
}

// writeRegistration answers a PUT that stored a registration. TS 29.503 tables
// 6.2.3.2.3.1-3 and 6.2.3.5.2.1-3: "201 Created" with "a representation of the
// created" resource, and its URI in Location (tables -4), or "200 OK" with "a
// representation of the updated" one. 204 is allowed too, but the Open5GS SMF
// does not take it.
func writeRegistration(w http.ResponseWriter, r *http.Request, created bool, members map[string]json.RawMessage) {
	// TS 29.500 §6.6.2: the supported features are those of both sides; we have
	// none of the optional ones.
	delete(members, "supportedFeatures")
	status := http.StatusOK
	if created {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		w.Header().Set("Location", scheme+"://"+r.Host+r.URL.Path)
		status = http.StatusCreated
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(members)
}

func (s *Server) handleAMFRegistrationPut(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}

	var reg amfRegistration
	members, ok := readRegistration(w, r, &reg)
	// TS 29.503 table 6.2.6.2.2-1: these are mandatory.
	if !ok || !checkMembers(w, members, "amfInstanceId", "deregCallbackUri", "guami", "ratType") || !checkGUAMI(w, reg.GUAMI) {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	// TS 29.503 table 6.2.7.3-1: 404 USER_NOT_FOUND.
	sub, err := s.store.GetSubscriberByIMSI(ctx, imsi)
	created := err == nil && deref(sub.ServingAMF) == ""
	if err == nil {
		ts := time.Now().UTC()
		amfAddr := reg.GUAMI.String()
		stored := maps.Clone(members)
		if old := readStored(deref(sub.ServingAMFRegistration)); members["pei"] == nil && old["pei"] != nil {
			// Table 6.2.6.2.2-1: without a PEI "the UDM/UDR shall not delete
			// the PEI value stored from a previous registration".
			stored["pei"] = old["pei"]
		}
		doc := storedJSON(stored)
		err = s.store.UpdateServingAMF(ctx, imsi, &repository.ServingAMFUpdate{
			ServingAMF:    &amfAddr,
			AMFInstanceID: &reg.AMFInstanceID,
			Timestamp:     &ts,
			Registration:  &doc,
		})
	}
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

	s.log.Info("udm: AMF registered", append(metaFields, zap.String("imsi", imsi), zap.String("amf", reg.GUAMI.String()))...)
	// Table 6.2.6.2.2-1: the purgeFlag "shall not be included in the
	// Registration service operation"; a new registration is not purged.
	delete(members, "purgeFlag")
	writeRegistration(w, r, created, members)
}

// handleAMFRegistrationPatch is the deregistration (purge) of the AMF (TS
// 29.503 §5.3.2.4.2) and the update of a parameter (§5.3.2.6.2). What the body
// leaves out does not change (table 6.2.6.2.7-1 NOTE).
func (s *Server) handleAMFRegistrationPatch(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}

	var mod struct {
		GUAMI     *guami `json:"guami"`
		PurgeFlag *bool  `json:"purgeFlag"`
		PEI       string `json:"pei"`
	}
	members, ok := readRegistration(w, r, &mod)
	if !ok || !checkGUAMI(w, mod.GUAMI) {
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
		s.log.Error("udm: amf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	stored := deref(sub.ServingAMF)
	if stored == "" {
		// Table 6.2.3.2.3.2-3.
		problemJSON(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no AMF is registered")
		return
	}

	// §5.3.2.4.2 step 2a: "The UDM shall check whether the received GUAMI
	// matches the stored GUAMI. If so, the UDM shall set the PurgeFlag."
	match := mod.GUAMI.sameAMFSet(stored)
	if match {
		var doc *string
		if old := readStored(deref(sub.ServingAMFRegistration)); old != nil {
			modifyRegistration(old, members)
			merged := storedJSON(old)
			doc = &merged
		}
		err = s.store.ModifyServingAMF(ctx, imsi, stored, mod.PurgeFlag, doc)
		if err == repository.ErrNotFound { // another AMF registered just now
			match, err = false, nil
		}
		if err != nil {
			s.log.Error("udm: amf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
			systemFailure(w)
			return
		}
	}
	if !match {
		// Step 2b: "Otherwise the UDM responds with "403 Forbidden"."
		s.log.Warn("udm: AMF is not the registered one", append(metaFields, zap.String("imsi", imsi),
			zap.String("amf", mod.GUAMI.String()), zap.String("registered", stored))...)
		problemJSON(w, http.StatusForbidden, "INVALID_GUAMI", "not the registered AMF")
		return
	}
	s.maybeRecordPEI(ctx, imsi, mod.PEI, metaFields)

	msg := "udm: AMF registration updated"
	if mod.PurgeFlag != nil && *mod.PurgeFlag {
		msg = "udm: AMF deregistered (purged)"
	}
	s.log.Info(msg, append(metaFields, zap.String("imsi", imsi), zap.String("amf", mod.GUAMI.String()))...)
	w.WriteHeader(http.StatusNoContent)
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

// ── The stored registrations ─────────────────────────────────────────────────

// notStored are the members that say something about the request only: "Not
// applicable for Nudr and Nudm_UECM GET operation", "Shall be absent on Nudm",
// or in "request messages" (TS 29.503 tables 6.2.6.2.2-1 and 6.2.6.2.4-1). The
// purge flag has its own column.
var notStored = []string{"initialRegistrationInd", "emergencyRegistrationInd", "drFlag", "contextInfo", "udrRestartInd", "supportedFeatures", "purgeFlag"}

func storedJSON(members map[string]json.RawMessage) string {
	out := maps.Clone(members)
	for _, name := range notStored {
		delete(out, name)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// readStored returns nil if there is none: the registration is of an older
// version, which did not store it.
func readStored(doc string) (members map[string]json.RawMessage) {
	json.Unmarshal([]byte(doc), &members)
	return members
}

// modifyRegistration applies a PATCH to the members that may change (TS 29.503
// table 6.2.6.2.7-1), as a JSON Merge Patch (RFC 7396).
func modifyRegistration(doc, patch map[string]json.RawMessage) {
	for _, name := range []string{"pei", "imsVoPs", "backupAmfInfo", "epsInterworkingInfo", "ueSrvccCapability", "ueMINTCapability"} {
		raw, ok := patch[name]
		if !ok {
			continue // NOTE: "Absence of optional attributes indicates: no modification."
		}
		var target, change any
		json.Unmarshal(doc[name], &target)
		json.Unmarshal(raw, &change)
		merged := mergeJSON(target, change)
		if list, isList := merged.([]any); merged == nil || isList && len(list) == 0 {
			// "An empty array indicates that the complete backupAmfInfo shall
			// be deleted."
			delete(doc, name)
			continue
		}
		doc[name], _ = json.Marshal(merged)
	}
}

// mergeJSON is MergePatch of RFC 7396 §2.
func mergeJSON(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for name, value := range p {
		if value == nil {
			delete(t, name)
		} else {
			t[name] = mergeJSON(t[name], value)
		}
	}
	return t
}

// ── GET /registrations ───────────────────────────────────────────────────────

// registrationDataSets is TS 29.503 table 6.2.6.2.19-1, with what we have.
type registrationDataSets struct {
	AMF3GPP map[string]json.RawMessage `json:"amf3Gpp,omitempty"`
	SMF     *smfRegistrationInfo       `json:"smfRegistration,omitempty"`
}

type smfRegistrationInfo struct {
	List []map[string]json.RawMessage `json:"smfRegistrationList"`
}

// handleGetRegistrations is TS 29.503 §5.3.2.5.10.
func (s *Server) handleGetRegistrations(w http.ResponseWriter, r *http.Request) {
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}
	// Table 6.2.3.9.3.1-1 has the names as optional, the OpenAPI file as
	// required. Without them the answer has all data sets.
	query := r.URL.Query()
	wantAMF, wantSMF, filter := true, true, false
	if values := query["registration-dataset-names"]; len(values) > 0 {
		names, detail := parseDatasetNames(values)
		if detail != "" {
			badParam(w, "OPTIONAL_QUERY_PARAM_INCORRECT", "query: registration-dataset-names", "registration-"+detail)
			return
		}
		wantAMF, wantSMF = slices.Contains(names, "AMF_3GPP"), slices.Contains(names, "SMF_PDU_SESSIONS")
		filter = wantSMF // "Only applicable if registration-dataset-names contains SMF_PDU_SESSIONS"
	}
	var nssai *snssai
	if v := query.Get("single-nssai"); v != "" && filter {
		if err := json.Unmarshal([]byte(v), &nssai); err != nil || nssai == nil {
			badParam(w, "OPTIONAL_QUERY_PARAM_INCORRECT", "query: single-nssai", "not an S-NSSAI")
			return
		}
	}
	dnn := ""
	if filter {
		dnn = normalizeDNN(query.Get("dnn"))
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	sub, err := s.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		userNotFound(w)
		return
	}
	var sessions []models.ServingPDUSession
	if err == nil && wantSMF {
		sessions, err = s.store.ListServingPDUSessions(ctx, imsi)
	}
	if err != nil {
		s.log.Error("udm: get registrations db error", zap.String("imsi", imsi), zap.Error(err))
		systemFailure(w)
		return
	}

	var resp registrationDataSets
	if doc := readStored(deref(sub.ServingAMFRegistration)); wantAMF && doc != nil {
		if sub.ServingAMFPurged != nil && *sub.ServingAMFPurged {
			doc["purgeFlag"] = json.RawMessage("true")
		}
		resp.AMF3GPP = doc
	}
	var list []map[string]json.RawMessage
	for _, sess := range sessions {
		doc := readStored(sess.Registration)
		if doc == nil || dnn != "" && normalizeDNN(sess.DNN) != dnn {
			continue
		}
		if nssai != nil {
			// "When present without Slice Differentiator (sd), all slices
			// identified by the given Slice/Service Type (sst) and any sd
			// value (if any) shall be considered matching".
			var n snssai
			json.Unmarshal(doc["singleNssai"], &n)
			if n.SST != nssai.SST || nssai.SD != "" && !strings.EqualFold(n.SD, nssai.SD) {
				continue
			}
		}
		list = append(list, doc)
	}
	if list != nil {
		resp.SMF = &smfRegistrationInfo{List: list}
	}
	if resp.AMF3GPP == nil && resp.SMF == nil {
		// Table 6.2.3.9.3.1-3.
		problemJSON(w, http.StatusNotFound, "CONTEXT_NOT_FOUND", "no such registration")
		return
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
	members, ok := readRegistration(w, r, &reg)
	// TS 29.503 table 6.2.6.2.4-1: these are mandatory.
	if !ok || !checkMembers(w, members, "smfInstanceId", "pduSessionId", "singleNssai", "plmnId") {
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

	sessions, err := s.store.ListServingPDUSessions(ctx, imsi)
	if err != nil {
		s.log.Error("udm: smf reg db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	created := !slices.ContainsFunc(sessions, func(p models.ServingPDUSession) bool { return p.PDUSessionID == pduSessionID })

	rec := &models.ServingPDUSession{
		IMSI:          imsi,
		PDUSessionID:  pduSessionID,
		SMFInstanceID: reg.SMFInstanceID,
		SMFSetID:      reg.SMFSetID,
		DNN:           reg.DNN,
		SNSSAI:        canonicalJSON(reg.SingleNSSAI),
		PLMNIDStr:     canonicalPLMN(reg.PLMNId),
		Registration:  storedJSON(members),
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
	writeRegistration(w, r, created, members)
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
