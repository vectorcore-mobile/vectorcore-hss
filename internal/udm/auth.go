package udm

// auth.go — Nudm_UEAuthentication handler.
//
// POST /nudm-ueau/v{1,2}/{supi}/security-information/generate-auth-data
//
// Called by Open5GS AUSF when a UE initiates a 5G registration.
// We run Milenage and the key derivation of 5G AKA or EAP-AKA' and return the
// auth vector.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// authRequest is the JSON body sent by the AUSF.
type authRequest struct {
	ServingNetworkName    string      `json:"servingNetworkName"`
	AUSFInstanceID        string      `json:"ausfInstanceId"`
	ResynchronizationInfo *resyncInfo `json:"resynchronizationInfo,omitempty"`
	CellCagInfo           []string    `json:"cellCagInfo,omitempty"`
	DisasterRoamingInd    bool        `json:"disasterRoamingInd,omitempty"`
}

type resyncInfo struct {
	Rand string `json:"rand"`
	Auts string `json:"auts"`
}

// authResponse is the JSON body returned to the AUSF.
type authResponse struct {
	AuthType             string `json:"authType"`
	SUPI                 string `json:"supi"`
	AuthenticationVector any    `json:"authenticationVector"`
}

type authVector5GAKA struct {
	AVType   string `json:"avType"`
	Rand     string `json:"rand"`
	Autn     string `json:"autn"`
	XresStar string `json:"xresStar"`
	Kausf    string `json:"kausf"`
}

type authVectorEAPAKAPrime struct {
	AVType  string `json:"avType"`
	Rand    string `json:"rand"`
	Xres    string `json:"xres"`
	Autn    string `json:"autn"`
	CKPrime string `json:"ckPrime"`
	IKPrime string `json:"ikPrime"`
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
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody)).Decode(&req); err != nil {
		badBody(w)
		return
	}

	// TS 29.503 table 6.3.6.2.2-1: both are mandatory.
	snn := req.ServingNetworkName
	switch {
	case snn == "":
		badParam(w, causeMandatoryIEMissing, "/servingNetworkName", "missing")
		return
	case req.AUSFInstanceID == "":
		badParam(w, causeMandatoryIEMissing, "/ausfInstanceId", "missing")
		return
	case !snnPattern.MatchString(snn):
		badParam(w, causeMandatoryIEIncorrect, "/servingNetworkName", "not a serving network name")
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

	// TS 29.503 §5.4.2.2.2 step 2b: 403 if "none of the CAG IDs in the CAG cell
	// match any of the CAG IDs in the allowed CAG list" (our subscriptions have
	// no such list) or for "roaming restrictions". TS 33.501 §6.1.2: "For the
	// Disaster Roaming, the UDM shall check the local configuration"; we have
	// none that allows it.
	if len(req.CellCagInfo) > 0 || req.DisasterRoamingInd {
		s.log.Warn("udm: auth refused", append(metaFields, zap.String("imsi", imsi),
			zap.Strings("cag_cell", req.CellCagInfo), zap.Bool("disaster_roaming", req.DisasterRoamingInd))...)
		problemJSON(w, http.StatusForbidden, "AUTHENTICATION_REJECTED", "CAG cell or Disaster Roaming is not allowed")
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
	// TS 33.501 §6.1.2: "Based on SUPI, the UDM/ARPF shall choose the
	// authentication method."
	method := models.AuthMethod5GAKA
	if auc.AuthenticationMethod != nil && *auc.AuthenticationMethod != "" {
		method = *auc.AuthenticationMethod
	}
	vector, sqn, err := s.generateVector(ctx, auc, profile, method, snn)
	if err != nil {
		s.log.Error("udm: auth vector generation failed", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}

	// TS 33.102 §6.3.2: each vector starts with "a fresh sequence number SQN".
	// The other GeoRed nodes get a value above the one of this vector, also
	// after a resynchronisation, so that they do not use it again; one SEQ (32)
	// higher, as for Cx and Zh.
	s.pub.PublishSQNUpdate(auc.AUCID, sqn+32)

	resp := authResponse{AuthType: method, SUPI: "imsi-" + imsi, AuthenticationVector: vector}

	s.log.Info("udm: auth success", append(metaFields, zap.String("imsi", imsi), zap.String("snn", snn), zap.String("method", method))...)
	jsonOK(w, resp)
}

// generateVector returns the authenticationVector of the answer (TS 29.503
// tables 6.3.6.2.4-1 and 6.3.6.2.5-1) and the SQN in it.
func (s *Server) generateVector(ctx context.Context, auc *models.AUC, profile *models.AlgorithmProfile, method, snn string) (any, int64, error) {
	switch method {
	case models.AuthMethod5GAKA:
		v, err := crypto.Generate5GAKAVector(auc, profile, snn, s.store, ctx)
		if err != nil {
			return nil, 0, err
		}
		return authVector5GAKA{
			AVType:   "5G_HE_AKA",
			Rand:     hex.EncodeToString(v.RAND),
			Autn:     hex.EncodeToString(v.AUTN),
			XresStar: hex.EncodeToString(v.XRESStar),
			Kausf:    hex.EncodeToString(v.KAUSF),
		}, v.SQN, nil
	case models.AuthMethodEAPAKAPrime:
		v, err := crypto.GenerateEAPAKAPrimeVector(auc, profile, snn, s.store, ctx)
		if err != nil {
			return nil, 0, err
		}
		return authVectorEAPAKAPrime{
			AVType:  "EAP_AKA_PRIME",
			Rand:    hex.EncodeToString(v.RAND),
			Xres:    hex.EncodeToString(v.XRES),
			Autn:    hex.EncodeToString(v.AUTN),
			CKPrime: hex.EncodeToString(v.CKPrime),
			IKPrime: hex.EncodeToString(v.IKPrime),
		}, v.SQN, nil
	}
	return nil, 0, fmt.Errorf("authentication method %q of the subscriber is not supported", method)
}

// authEvent is TS 29.503 table 6.3.6.2.7-1, without the optional members that
// are not used. Success is a pointer to see if it is there.
type authEvent struct {
	NFInstanceID       string `json:"nfInstanceId"`
	Success            *bool  `json:"success"`
	TimeStamp          string `json:"timeStamp"`
	AuthType           string `json:"authType"`
	ServingNetworkName string `json:"servingNetworkName"`
	AuthRemovalInd     *bool  `json:"authRemovalInd,omitempty"`
}

// snnPattern is ServingNetworkName of TS 29.503 Nudm_UEAU.
var snnPattern = regexp.MustCompile(`^(5G:mnc[0-9]{3}[.]mcc[0-9]{3}[.]3gppnetwork[.]org(:[A-F0-9]{11})?|5G:NSWO)$`)

const maxAuthBody = 64 << 10

// readAuthEvent reads and checks an AuthEvent. All members of the struct are
// mandatory (TS 29.503 table 6.3.6.2.7-1).
func readAuthEvent(w http.ResponseWriter, r *http.Request) (ev authEvent, when time.Time, ok bool) {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBody)).Decode(&ev); err != nil {
		badBody(w)
		return ev, when, false
	}
	for _, m := range []struct {
		name    string
		missing bool
	}{
		{"nfInstanceId", ev.NFInstanceID == ""},
		{"success", ev.Success == nil},
		{"timeStamp", ev.TimeStamp == ""},
		{"authType", ev.AuthType == ""},
		{"servingNetworkName", ev.ServingNetworkName == ""},
	} {
		if m.missing {
			badParam(w, causeMandatoryIEMissing, "/"+m.name, "missing")
			return ev, when, false
		}
	}
	when, err := time.Parse(time.RFC3339, ev.TimeStamp)
	for _, m := range []struct {
		name string
		bad  bool
	}{
		// AuthType is an enumeration that can be extended: any string.
		{"nfInstanceId", len(ev.NFInstanceID) > 64},
		{"timeStamp", err != nil},
		{"authType", len(ev.AuthType) > 32},
		{"servingNetworkName", !snnPattern.MatchString(ev.ServingNetworkName)},
	} {
		if m.bad {
			badParam(w, causeMandatoryIEIncorrect, "/"+m.name, "not valid")
			return ev, when, false
		}
	}
	return ev, when, true
}

// handleAuthEvent stores the result of an authentication.
// POST /nudm-ueau/v{1,2}/{supi}/auth-events
//
// TS 29.503 §5.4.2.3.2, table 6.3.3.3.3.1-3: 201 with the URI of the created
// resource in Location; the AuthEvent in the body is optional, but the
// Open5GS AUSF needs it.
func (s *Server) handleAuthEvent(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}
	ev, when, ok := readAuthEvent(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	// Table 6.3.3.3.3.1-3: 404 USER_NOT_FOUND.
	if _, err := s.store.GetAUCByIMSI(ctx, imsi); err == repository.ErrNotFound {
		userNotFound(w)
		return
	} else if err != nil {
		s.log.Error("udm: auth event db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		systemFailure(w)
		return
	}
	rec := models.AuthEvent{
		IMSI:               imsi,
		ServingNetworkName: ev.ServingNetworkName,
		AuthEventID:        hex.EncodeToString(id),
		NFInstanceID:       ev.NFInstanceID,
		AuthType:           ev.AuthType,
		Success:            *ev.Success,
		Timestamp:          when.UTC(),
	}
	if err := s.store.PutAuthEvent(ctx, &rec); err != nil {
		s.log.Error("udm: auth event db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	s.log.Info("udm: authentication result stored", append(metaFields,
		zap.String("imsi", imsi), zap.String("snn", rec.ServingNetworkName), zap.Bool("success", rec.Success))...)

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	w.Header().Set("Location", scheme+"://"+r.Host+r.URL.Path+"/"+rec.AuthEventID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(ev)
}

// handleAuthEventRemoval removes the result of an authentication.
// PUT /nudm-ueau/v{1,2}/{supi}/auth-events/{authEventId}
//
// TS 29.503 §5.4.2.3.3: "The payload of the body shall contain the indication
// to remove authentication result", and the UDM "shall remove the
// Authentication result of the UE by completely replacing the individual
// AuthEvent resource". What is left says that there is no success.
func (s *Server) handleAuthEventRemoval(w http.ResponseWriter, r *http.Request) {
	metaFields := sbi.RequestMetaFromContext(r.Context()).LogFields()
	imsi, err := resolveIMSI(r)
	if err != nil {
		identityError(w, "{supi}", err)
		return
	}
	ev, when, ok := readAuthEvent(w, r)
	if !ok {
		return
	}
	if ev.AuthRemovalInd == nil {
		badParam(w, causeMandatoryIEMissing, "/authRemovalInd", "missing")
		return
	}
	if !*ev.AuthRemovalInd {
		badParam(w, causeMandatoryIEIncorrect, "/authRemovalInd", "only a removal is possible")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	err = s.store.RemoveAuthEvent(ctx, &models.AuthEvent{
		IMSI:               imsi,
		ServingNetworkName: ev.ServingNetworkName,
		AuthEventID:        chi.URLParam(r, "authEventId"),
		NFInstanceID:       ev.NFInstanceID,
		AuthType:           ev.AuthType,
		Timestamp:          when.UTC(),
	})
	if err == repository.ErrNotFound {
		// Table 6.3.7.3-1: "Resource corresponding to the authEventId does not exist".
		problemJSON(w, http.StatusNotFound, "DATA_NOT_FOUND", "")
		return
	}
	if err != nil {
		s.log.Error("udm: auth event db error", append(metaFields, zap.String("imsi", imsi), zap.Error(err))...)
		systemFailure(w)
		return
	}
	s.log.Info("udm: authentication result removed", append(metaFields, zap.String("imsi", imsi), zap.String("snn", ev.ServingNetworkName))...)
	w.WriteHeader(http.StatusNoContent)
}
