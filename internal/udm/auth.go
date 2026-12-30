package udm

// auth.go — Nudm_UEAuthentication handler.
//
// POST /nudm-ueau/v{1,2}/{supi}/security-information/generate-auth-data
//
// Called by Open5GS AUSF when a UE initiates a 5G registration.
// We run Milenage + 5G-AKA key derivation and return the auth vector.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// authRequest is the JSON body sent by the AUSF.
type authRequest struct {
	ServingNetworkName    string      `json:"servingNetworkName"`
	AUSFInstanceID        string      `json:"ausfInstanceId"`
	ResynchronizationInfo *resyncInfo `json:"resynchronizationInfo,omitempty"`
}

type resyncInfo struct {
	Rand string `json:"rand"`
	Auts string `json:"auts"`
}

// authResponse is the JSON body returned to the AUSF.
type authResponse struct {
	AuthType             string           `json:"authType"`
	SUPI                 string           `json:"supi"`
	AuthenticationVector *authVector5GAKA `json:"authenticationVector"`
}

type authVector5GAKA struct {
	AVType   string `json:"avType"`
	Rand     string `json:"rand"`
	Autn     string `json:"autn"`
	XresStar string `json:"xresStar"`
	Kausf    string `json:"kausf"`
}

func (s *Server) handleGenerateAuthData(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	supiRaw := chi.URLParam(r, "supi")
	imsi, err := ParseSUPIWithKeys(supiRaw, s.hnet)
	if err != nil {
		s.log.Warn("udm: auth bad SUPI", append(metaFields, zap.String("supi", supiRaw), zap.Error(err))...)
		identityError(w, "{supiOrSuci}", err)
		return
	}

	var req authRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		badBody(w)
		return
	}

	snn := req.ServingNetworkName
	if snn == "" {
		badParam(w, causeMandatoryIEMissing, "/servingNetworkName", "missing")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	auc, err := s.store.GetAUCByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		s.log.Warn("udm: auth unknown IMSI", append(metaFields, zap.String("imsi", imsi))...)
		userNotFound(w)
		return
	}
	if err != nil {
		s.log.Error("udm: auth db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	profile, err := crypto.LoadProfile(ctx, s.store, auc.AlgorithmProfileID)
	if err != nil {
		s.log.Error("udm: auth profile load error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	if req.ResynchronizationInfo != nil {
		// TS 33.501 §6.1.3.3.2: the UDM/ARPF acts as in TS 33.102 §6.3.5.
		// Steps 4 to 6 there: reset to SQN_MS if AUTS verifies, a new vector
		// either way.
		randBytes, err1 := hex.DecodeString(req.ResynchronizationInfo.Rand)
		autsBytes, err2 := hex.DecodeString(req.ResynchronizationInfo.Auts)
		// TS 29.503 A.4, Rand and Auts: 32 and 28 hexadecimal digits.
		if err1 != nil || err2 != nil || len(randBytes) != 16 || len(autsBytes) != 14 {
			badParam(w, causeOptionalIEIncorrect, "/resynchronizationInfo", "rand or auts is not valid")
			return
		}
		var reset bool
		auc, reset, err = crypto.Resynchronise(ctx, s.store, auc, profile, append(randBytes, autsBytes...))
		if err != nil {
			s.log.Error("udm: auth resync failed", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
			systemFailure(w)
			return
		}
		if reset {
			s.log.Info("udm: auth SQN re-synchronised", append(metaFields, zap.String("imsi", imsi))...)
		} else {
			s.log.Warn("udm: auth AUTS does not verify; SQN not reset", append(metaFields, zap.String("imsi", imsi))...)
		}
	}
	vec, err := crypto.Generate5GAKAVector(auc, profile, snn, s.store, ctx)
	if err != nil {
		s.log.Error("udm: auth vector generation failed", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	// TS 33.102 §6.3.2: each vector starts with "a fresh sequence number SQN".
	// The other GeoRed nodes get a value above the one of this vector, also
	// after a resynchronisation, so that they do not use it again; one SEQ (32)
	// higher, as for Cx and Zh.
	s.pub.PublishSQNUpdate(auc.AUCID, vec.SQN+32)

	resp := authResponse{
		AuthType: "5G_AKA",
		SUPI:     "imsi-" + imsi,
		AuthenticationVector: &authVector5GAKA{
			AVType:   "5G_HE_AKA",
			Rand:     hex.EncodeToString(vec.RAND),
			Autn:     hex.EncodeToString(vec.AUTN),
			XresStar: hex.EncodeToString(vec.XRESStar),
			Kausf:    hex.EncodeToString(vec.KAUSF),
		},
	}

	s.log.Info("udm: auth success", append(metaFields, zap.String("imsi", imsi), zap.String("snn", snn))...)
	jsonOK(w, resp)
}

// handleAuthEvent receives auth success/failure notifications from the AUSF.
// POST /nudm-ueau/v{1,2}/{supi}/auth-events
//
// Per TS 29.503 §5.2.2.4, the AUSF POSTs an AuthEvent body and expects the
// UDM to echo it back in the 201 Created response. Open5GS AUSF parses the
// response body to confirm the event was committed; an empty body causes it
// to log "No AuthEvent" and return 400 to the AMF.
func (s *Server) handleAuthEvent(w http.ResponseWriter, r *http.Request) {
	var event json.RawMessage
	if err := json.NewDecoder(r.Body).Decode(&event); err != nil || len(event) == 0 {
		// Body missing or unreadable — return minimal valid AuthEvent.
		event = json.RawMessage(`{"success":true}`)
	}
	// Location header must be an absolute URI per TS 29.503 §5.2.2.4.
	// Open5GS AUSF validates the scheme at conv.c:554.
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	w.Header().Set("Location", scheme+"://"+r.Host+r.URL.Path+"/1")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	w.Write(event)
}
