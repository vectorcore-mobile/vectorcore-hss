package ausf

// auth.go - the Nausf_UEAuthentication operations, with the confirmation of 5G
// AKA. The EAP session of EAP-AKA' is in eap.go.

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

const maxBodySize = 64 << 10

const contentTypeHAL = "application/3gppHal+json"

// Patterns of TS 29.503 Nudm_UEAU (ServingNetworkName, Rand, Auts), TS 29.509
// (ResStar) and TS 29.500 §5.2.3.2.15 (3gpp-Sbi-Originating-Network-Id).
var (
	snnPattern     = regexp.MustCompile(`^5G:mnc([0-9]{3})[.]mcc([0-9]{3})[.]3gppnetwork[.]org(?::([A-F0-9]{11}))?$`)
	randPattern    = regexp.MustCompile(`^[A-Fa-f0-9]{32}$`)
	autsPattern    = regexp.MustCompile(`^[A-Fa-f0-9]{28}$`)
	resStarPattern = randPattern
	xresPattern    = regexp.MustCompile(`^(?:[A-Fa-f0-9]{2}){4,16}$`)
	cagPattern     = regexp.MustCompile(`^[A-Fa-f0-9]{8}$`) // TS 29.571 CagId
	origNetPattern = regexp.MustCompile(`^([0-9]{3})-([0-9]{2,3})(?:-([A-Fa-f0-9]{11}))?[ \t]*(?:;.*)?$`)
)

const origNetHeader = "3gpp-Sbi-Originating-Network-Id"

// authenticationInfo is TS 29.509 table 6.1.6.2.2-1, without the members
// that are not used. Unknown members are ignored.
type authenticationInfo struct {
	SupiOrSuci            string      `json:"supiOrSuci"`
	ServingNetworkName    string      `json:"servingNetworkName"`
	ResynchronizationInfo *resyncInfo `json:"resynchronizationInfo"`
	CellCagInfo           []string    `json:"cellCagInfo"`
	DisasterRoamingInd    bool        `json:"disasterRoamingInd"`
}

// ueAuthenticationCtx is TS 29.509 table 6.1.6.2.3-1.
//
// AuthData is an av5gAka, or for EAP an EapPayload in base64 (table 6.1.6.3.2-1).
type ueAuthenticationCtx struct {
	AuthType           string          `json:"authType"`
	AuthData           any             `json:"5gAuthData"`
	Links              map[string]link `json:"_links"`
	ServingNetworkName string          `json:"servingNetworkName"`
}

// av5gAka is TS 29.509 table 6.1.6.2.5-1.
type av5gAka struct {
	Rand      string `json:"rand"`
	Autn      string `json:"autn"`
	HxresStar string `json:"hxresStar"`
}

type link struct {
	Href string `json:"href"`
}

// confirmationDataResponse is TS 29.509 table 6.1.6.2.8-1.
type confirmationDataResponse struct {
	AuthResult string `json:"authResult"`
	SUPI       string `json:"supi,omitempty"`
	Kseaf      string `json:"kseaf,omitempty"`
}

func readBody(w http.ResponseWriter, r *http.Request, v any) *problem {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return newProblem(http.StatusRequestEntityTooLarge, "", "body is too large")
		}
		return newProblem(http.StatusBadRequest, causeInvalidMsgFormat, "body could not be read")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return newProblem(http.StatusBadRequest, causeInvalidMsgFormat, "body is not valid JSON of the expected type")
	}
	return nil
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, what string, err error, fields ...zap.Field) {
	var p *problem
	if !errors.As(err, &p) {
		p = newProblem(http.StatusInternalServerError, causeUnspecifiedNFFailure, "")
	}
	fields = append(fields, zap.Int("status", p.Status), zap.String("cause", p.Cause), zap.String("detail", p.Detail))
	s.log.Warn("ausf: "+what, append(sbi.RequestMetaFromContext(r.Context()).LogFields(), fields...)...)
	writeProblem(w, p)
}

// handleAuthenticate is POST /ue-authentications (TS 29.509 §5.2.2.2.2 steps
// 1 and 2, §6.1.3.2.3.1).
func (s *Server) handleAuthenticate(w http.ResponseWriter, r *http.Request) {
	const what = "authentication request refused"
	var req authenticationInfo
	if p := readBody(w, r, &req); p != nil {
		s.fail(w, r, what, p)
		return
	}
	if p := req.check(); p != nil {
		s.fail(w, r, what, p)
		return
	}
	ue, snn := zap.String("supi_or_suci", req.SupiOrSuci), zap.String("snn", req.ServingNetworkName)
	if p := s.authorizeServingNetwork(req.ServingNetworkName, r.Header.Get(origNetHeader)); p != nil {
		s.fail(w, r, what, p, ue, snn)
		return
	}
	if req.DisasterRoamingInd {
		// TS 33.501 §6.1.2: "For the Disaster Roaming, the AUSF shall check the
		// local configuration and, if allowed", ask the UDM. We have no
		// configuration that allows it.
		s.fail(w, r, what, newProblem(http.StatusForbidden, causeServingNetworkNotAuthorized, "Disaster Roaming is not allowed"), ue, snn)
		return
	}
	if s.store.full() {
		s.fail(w, r, what, newProblem(http.StatusInternalServerError, causeInsufficientResources, errStoreFull.Error()), ue, snn)
		return
	}

	// TS 33.501 §6.1.3.3.2: for a synchronisation failure RAND and AUTS go to
	// the UDM, and the new vector starts a new authentication.
	av, err := s.udm.generateAuthData(r.Context(), req.SupiOrSuci, authInfoRequest{
		ServingNetworkName:    req.ServingNetworkName,
		AUSFInstanceID:        s.cfg.NFInstanceID,
		ResynchronizationInfo: req.ResynchronizationInfo,
		CellCagInfo:           req.CellCagInfo,
	})
	if err != nil {
		s.fail(w, r, "no vector from the UDM", err, ue, snn)
		return
	}

	// TS 33.501 §6.1.3.2.0 steps 3 to 5: store XRES*, and return only RAND,
	// AUTN and HXRES*. KSEAF is calculated when the RES* is confirmed.
	var eap *eapSession
	if av.authType == authTypeEAPAKAPrime {
		if eap, err = newEAPSession(av, &req); err != nil {
			s.fail(w, r, what, err, ue, snn)
			return
		}
	}
	c, err := s.store.add(av.supi, req.ServingNetworkName, av.xresStar, av.kausf)
	if err != nil {
		s.fail(w, r, what, newProblem(http.StatusInternalServerError, causeInsufficientResources, err.Error()), ue, snn)
		return
	}
	c.udm, c.eap = av.udm, eap // nobody knows the id yet
	location := s.root(r) + basePath + "/ue-authentications/" + c.id
	w.Header().Set("Location", location)
	s.log.Info("ausf: authentication started", append(sbi.RequestMetaFromContext(r.Context()).LogFields(),
		zap.String("supi", av.supi), snn, zap.String("method", av.authType), zap.Bool("resync", req.ResynchronizationInfo != nil))...)
	if eap != nil {
		// TS 29.509 §5.2.2.2.3.2 step 2a. Table 6.1.6.2.3-1: "a member whose
		// name is set to "eap-session"".
		writeJSON(w, http.StatusCreated, contentTypeHAL, ueAuthenticationCtx{
			AuthType:           av.authType,
			AuthData:           base64.StdEncoding.EncodeToString(eap.request),
			Links:              map[string]link{"eap-session": {Href: location + "/eap-session"}},
			ServingNetworkName: req.ServingNetworkName,
		})
		return
	}
	writeJSON(w, http.StatusCreated, contentTypeHAL, ueAuthenticationCtx{
		AuthType: authType5GAKA,
		AuthData: av5gAka{
			Rand:      hex.EncodeToString(av.rand),
			Autn:      hex.EncodeToString(av.autn),
			HxresStar: hex.EncodeToString(crypto.HXRESStar(av.rand, av.xresStar)),
		},
		// Table 6.1.6.2.3-1: "a member whose name is set to "5g-aka" and the
		// URI to perform the confirmation".
		Links:              map[string]link{"5g-aka": {Href: location + "/5g-aka-confirmation"}},
		ServingNetworkName: req.ServingNetworkName,
	})
}

func (req *authenticationInfo) check() *problem {
	if req.SupiOrSuci == "" {
		return badIE(causeMandatoryIEMissing, "/supiOrSuci", "missing")
	}
	if !validUEID(req.SupiOrSuci) {
		return badIE(causeMandatoryIEIncorrect, "/supiOrSuci", "not a SUPI or SUCI")
	}
	if req.ServingNetworkName == "" {
		return badIE(causeMandatoryIEMissing, "/servingNetworkName", "missing")
	}
	if !snnPattern.MatchString(req.ServingNetworkName) && req.ServingNetworkName != "5G:NSWO" {
		return badIE(causeMandatoryIEIncorrect, "/servingNetworkName", "not a serving network name")
	}
	if ri := req.ResynchronizationInfo; ri != nil {
		if !randPattern.MatchString(ri.Rand) {
			return badIE(causeOptionalIEIncorrect, "/resynchronizationInfo/rand", "not 16 bytes in hexadecimal")
		}
		if !autsPattern.MatchString(ri.Auts) {
			return badIE(causeOptionalIEIncorrect, "/resynchronizationInfo/auts", "not 14 bytes in hexadecimal")
		}
	}
	for i, id := range req.CellCagInfo {
		if !cagPattern.MatchString(id) {
			return badIE(causeOptionalIEIncorrect, fmt.Sprintf("/cellCagInfo/%d", i), "not a CAG identifier")
		}
	}
	return nil
}

// authorizeServingNetwork is TS 33.501 §6.1.2: "the AUSF shall check that the
// requesting SEAF in the serving network identified by the
// 3gpp-Sbi-Originating-Network-Id header ... is entitled to use the serving
// network name", and without the header "may authorize the serving network
// based on its name".
func (s *Server) authorizeServingNetwork(snn, origNet string) *problem {
	refused := newProblem(http.StatusForbidden, causeServingNetworkNotAuthorized, "")
	name := snnPattern.FindStringSubmatch(snn)
	if name == nil {
		return refused // 5G:NSWO, which is not supported
	}
	plmn := plmnKey(name[2], name[1])
	if !s.allowed[plmn] {
		return refused
	}
	if origNet == "" {
		return nil
	}
	from := origNetPattern.FindStringSubmatch(origNet)
	if from == nil {
		return badIE(causeOptionalIEIncorrect, "header: "+origNetHeader, "malformed")
	}
	if plmnKey(from[1], from[2]) != plmn || !equalNID(from[3], name[3]) {
		return refused
	}
	return nil
}

func equalNID(a, b string) bool {
	if a == "" || b == "" {
		return a == b
	}
	x, errX := hex.DecodeString("0" + a)
	y, errY := hex.DecodeString("0" + b)
	return errX == nil && errY == nil && string(x) == string(y)
}

// handleConfirm is PUT .../5g-aka-confirmation (TS 29.509 §5.2.2.2.2 steps 3
// and 4, TS 33.501 §6.1.3.2.0 steps 11 and 12).
func (s *Server) handleConfirm(w http.ResponseWriter, r *http.Request) {
	const what = "confirmation refused"
	var req struct {
		ResStar json.RawMessage `json:"resStar"`
	}
	if p := readBody(w, r, &req); p != nil {
		s.fail(w, r, what, p)
		return
	}
	resStar, p := parseResStar(req.ResStar)
	if p != nil {
		s.fail(w, r, what, p)
		return
	}
	c, ok := s.store.get(chi.URLParam(r, "authCtxId"))
	if !ok || c.eap != nil { // that one has an eap-session instead
		s.fail(w, r, what, contextNotFound())
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	matches := resStar != nil && subtle.ConstantTimeCompare(resStar, c.xresStar) == 1

	// The first confirmation decides. A repeated one gets the same answer, and
	// a different RES* afterwards is a failure that changes nothing.
	switch {
	case c.outcome == outcomeNone && !matches:
		s.failed(r, c, zap.Bool("reported_by_amf", resStar == nil))
	case c.outcome == outcomeNone:
		c.outcome, c.when = outcomeMatched, s.now()
	}

	if !matches || c.outcome == outcomeFailed {
		// Table 6.1.3.3.3.1-3: the result is in a 200, and SUPI and KSEAF are
		// only there for a success.
		writeJSON(w, http.StatusOK, "application/json", confirmationDataResponse{AuthResult: "AUTHENTICATION_FAILURE"})
		return
	}

	s.succeeded(r, c)
	writeJSON(w, http.StatusOK, "application/json", confirmationDataResponse{
		AuthResult: "AUTHENTICATION_SUCCESS",
		// DEVIATION(DEV-010): sent also when the AMF gave a SUPI; the Open5GS AMF needs it.
		SUPI:  c.key.supi,
		Kseaf: hex.EncodeToString(crypto.KSEAF(c.kausf, c.key.snn)),
	})
}

// failed ends an authentication without success, and reports it: TS 33.501
// §6.1.4.1a, the AUSF informs the UDM of an unsuccessful authentication too. The
// answer to the AMF is a failure either way.
func (s *Server) failed(r *http.Request, c *authContext, why zap.Field) {
	supi, snn := zap.String("supi", c.key.supi), zap.String("snn", c.key.snn)
	c.outcome, c.when = outcomeFailed, s.now()
	s.log.Warn("ausf: authentication failed", supi, snn, why)
	if _, err := s.udm.reportResult(detached(r), c.key.supi, c.udm, s.event(c.authType(), c.key.snn, false, c.when)); err != nil {
		s.log.Warn("ausf: failed authentication not reported to the UDM", supi, snn, zap.Error(err))
	}
}

// succeeded reports a success, unless the UDM knows it already.
//
// TS 33.501 §6.1.3.2.0 step 11: "If the RES* and XRES* are equal, the AUSF shall
// consider the authentication as successful", and it "shall inform UDM". Step 12:
// "If the authentication was successful, the K_SEAF shall be sent", with no
// condition on the report. §6.1.3.1 steps 8 and 10 have none either. So a report
// that fails is logged, and tried again if the AMF repeats its request.
func (s *Server) succeeded(r *http.Request, c *authContext) {
	if c.outcome != outcomeMatched {
		return
	}
	supi, snn := zap.String("supi", c.key.supi), zap.String("snn", c.key.snn)
	stored, err := s.udm.reportResult(detached(r), c.key.supi, c.udm, s.event(c.authType(), c.key.snn, true, c.when))
	if err != nil {
		s.log.Warn("ausf: successful authentication not reported to the UDM", supi, snn, zap.Error(err))
	} else {
		if stored.id == "" {
			s.log.Warn("ausf: the UDM gave no authEventId, the result cannot be removed later", supi, snn)
		}
		c.outcome, c.event = outcomeSuccess, stored
	}
	s.store.confirmed(c)
	s.log.Info("ausf: authentication successful", supi, snn)
}

// parseResStar returns nil for a null RES*, which TS 29.509 §5.2.2.2.2 step 3
// uses for a failure at the AMF. A missing one is an error (table 6.1.6.2.6-1).
func parseResStar(raw json.RawMessage) ([]byte, *problem) {
	if raw == nil {
		return nil, badIE(causeMandatoryIEMissing, "/resStar", "missing")
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, badIE(causeMandatoryIEIncorrect, "/resStar", "not a string or null")
	}
	if v == nil {
		return nil, nil
	}
	if !resStarPattern.MatchString(*v) {
		return nil, badIE(causeMandatoryIEIncorrect, "/resStar", "not 16 bytes in hexadecimal")
	}
	b, _ := hex.DecodeString(*v)
	return b, nil
}

func contextNotFound() *problem {
	return newProblem(http.StatusNotFound, causeContextNotFound, "")
}

func (s *Server) event(authType, snn string, success bool, when time.Time) authEvent {
	return authEvent{
		NFInstanceID:       s.cfg.NFInstanceID,
		Success:            success,
		TimeStamp:          when.UTC().Format("2006-01-02T15:04:05.000Z07:00"),
		AuthType:           authType,
		ServingNetworkName: snn,
	}
}

// handleRemove is DELETE .../5g-aka-confirmation (TS 29.509 §5.2.2.2.5) or
// .../eap-session (§5.2.2.2.6), for the authType of that one: the AMF purged the
// UE or its NAS security mode command failed.
func (s *Server) handleRemove(authType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.remove(w, r, authType) }
}

func (s *Server) remove(w http.ResponseWriter, r *http.Request, authType string) {
	id := chi.URLParam(r, "authCtxId")
	rec, ok := s.store.record(id)
	if !ok {
		if c, pending := s.store.get(id); !pending || c.authType() != authType {
			s.fail(w, r, "removal refused", contextNotFound())
			return
		}
		s.store.remove(id) // no success was reported, nothing to remove in the UDM
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if rec.authType != authType {
		s.fail(w, r, "removal refused", contextNotFound())
		return
	}
	if rec.event.id != "" {
		// TS 29.503 table 6.3.6.2.7-1: success is "Set to false in case of
		// authentication result removal".
		ev := s.event(rec.authType, rec.key.snn, false, rec.when)
		ev.AuthRemovalInd = true
		if err := s.udm.removeResult(detached(r), rec.key.supi, rec.event, ev); err != nil {
			s.fail(w, r, "authentication result not removed in the UDM", err, zap.String("supi", rec.key.supi))
			return // the record stays, the AMF can try again
		}
	}
	s.store.remove(id)
	s.log.Info("ausf: authentication result removed", zap.String("supi", rec.key.supi), zap.String("snn", rec.key.snn))
	w.WriteHeader(http.StatusNoContent)
}

// handleDeregister is POST /ue-authentications/deregister (TS 29.509
// §5.2.2.3): the UDM asks to "clear the stale security context", after the UE
// was authenticated through another AUSF. TS 33.501 §14.1.2.2: these are KAUSF
// and the counters for SoR and UPU, which we do not have. "It is responsibility
// of NF Service Consumers to ensure" that it is not the latest KAUSF.
func (s *Server) handleDeregister(w http.ResponseWriter, r *http.Request) {
	const what = "deregistration refused"
	var req struct {
		SUPI string `json:"supi"` // table 6.1.6.2.11-1
	}
	p := readBody(w, r, &req)
	switch {
	case p != nil:
	case req.SUPI == "":
		p = badIE(causeMandatoryIEMissing, "/supi", "missing")
	case !validUEID(req.SUPI) || isSUCI(req.SUPI):
		p = badIE(causeMandatoryIEIncorrect, "/supi", "not a SUPI")
	case !s.store.clearKeys(req.SUPI):
		p = contextNotFound() // table 6.1.3.2.4.2.2-2
	}
	if p != nil {
		s.fail(w, r, what, p, zap.String("supi", req.SUPI))
		return
	}
	s.log.Info("ausf: security context cleared", append(sbi.RequestMetaFromContext(r.Context()).LogFields(), zap.String("supi", req.SUPI))...)
	w.WriteHeader(http.StatusNoContent)
}
