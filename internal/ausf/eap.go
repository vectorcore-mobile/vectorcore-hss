package ausf

// eap.go - the EAP session of EAP-AKA' (TS 29.509 §5.2.2.2.3.2, TS 33.501
// §6.1.3.1). The AUSF is the EAP server, and the AMF passes the packets on.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/eapaka"
)

// maxResyncs is how often a UE can answer one authentication with a
// synchronisation failure. The specifications have no limit; without one it
// could go on for ever.
const maxResyncs = 1

// eapSession is the state of an EAP-AKA' authentication. The mutex of its
// authContext protects it.
type eapSession struct {
	request     []byte // the last EAP-Request
	rand        []byte
	xres, kAut  []byte
	kausf       []byte
	cellCagInfo []string
	sendSUPI    bool // the AMF gave a SUCI
	resyncs     int
	notified    bool // the request is the notification of a failure
	done        bool

	// The last accepted eapPayload and its answer, for a repeated POST.
	lastPayload [sha256.Size]byte
	lastAnswer  *eapAnswer
}

// eapAnswer is TS 29.509 table 6.1.6.2.7-1 (EapSession).
type eapAnswer struct {
	EapPayload string          `json:"eapPayload"`
	Kseaf      string          `json:"kSeaf,omitempty"`
	Links      map[string]link `json:"_links,omitempty"`
	AuthResult string          `json:"authResult"`
	SUPI       string          `json:"supi,omitempty"`
}

func newEAPSession(av *authVector, req *authenticationInfo) (*eapSession, error) {
	// RFC 3748 §4.1: "Initializing the first Identifier with a random number
	// rather than starting from zero is recommended".
	var id [1]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	e := &eapSession{cellCagInfo: req.CellCagInfo, sendSUPI: isSUCI(req.SupiOrSuci)}
	if err := e.challenge(id[0], av, req.ServingNetworkName); err != nil {
		return nil, err
	}
	return e, nil
}

// challenge makes the EAP-Request/AKA'-Challenge for a vector (TS 33.501
// §6.1.3.1 step 3). The error is one for the AMF.
func (e *eapSession) challenge(id byte, av *authVector, snn string) error {
	// Annex F.3: "When the SUPI Type is IMSI, the Identity shall be set to IMSI",
	// not to what the UE sent. The UDM has no other SUPIs.
	imsi, ok := strings.CutPrefix(av.supi, "imsi-")
	if !ok {
		return newProblem(http.StatusForbidden, causeAuthenticationRejected, "EAP-AKA' is only possible with an IMSI")
	}
	kAut, emsk, err := crypto.EAPAKAPrimeKeys(av.ckPrime, av.ikPrime, imsi)
	if err != nil {
		return badAnswer(err.Error())
	}
	request, err := eapaka.Challenge(id, av.rand, av.autn, snn, kAut)
	if err != nil {
		return badAnswer(err.Error())
	}
	e.request, e.rand, e.xres, e.kAut = request, av.rand, av.xres, kAut
	e.kausf = emsk[:32] // step 10: "the most significant 256 bits of EMSK"
	return nil
}

func (e *eapSession) id() byte { return e.request[1] }

// handleEAP is POST .../eap-session (TS 29.509 §5.2.2.2.3.2 steps 3 to 6).
func (s *Server) handleEAP(w http.ResponseWriter, r *http.Request) {
	const what = "EAP message refused"
	var req struct {
		EapPayload json.RawMessage `json:"eapPayload"`
	}
	if p := readBody(w, r, &req); p != nil {
		s.fail(w, r, what, p)
		return
	}
	payload, p := parseEAPPayload(req.EapPayload)
	if p != nil {
		s.fail(w, r, what, p)
		return
	}
	c, ok := s.store.get(chi.URLParam(r, "authCtxId"))
	if !ok || c.eap == nil {
		s.fail(w, r, what, contextNotFound())
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	e, sum := c.eap, sha256.Sum256(payload)
	if e.lastAnswer == nil || e.lastPayload != sum {
		if e.done {
			// §5.2.2.2.3.2: "This subresource should not persist after the EAP
			// exchanges". It is only here for a repeated POST.
			s.fail(w, r, what, contextNotFound())
			return
		}
		href := s.root(r) + basePath + "/ue-authentications/" + c.id + "/eap-session"
		answer, err := s.eapStep(r, c, payload, href)
		if err != nil {
			s.fail(w, r, what, err, zap.String("supi", c.key.supi), zap.String("snn", c.key.snn))
			return
		}
		e.lastPayload, e.lastAnswer = sum, answer
	}
	s.succeeded(r, c) // also for a repeated POST, if the UDM did not get the report

	contentType := "application/json"
	if e.lastAnswer.Links != nil {
		contentType = contentTypeHAL // table 6.1.3.4.3.1-3
	}
	writeJSON(w, http.StatusOK, contentType, e.lastAnswer)
}

// parseEAPPayload returns nil for null: TS 29.509 table 6.1.6.3.2-1, no EAP
// packet is transferred.
func parseEAPPayload(raw json.RawMessage) ([]byte, *problem) {
	if raw == nil {
		return nil, badIE(causeMandatoryIEMissing, "/eapPayload", "missing")
	}
	var v *string
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, badIE(causeMandatoryIEIncorrect, "/eapPayload", "not a string or null")
	}
	if v == nil {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(*v)
	if err != nil || len(b) == 0 {
		return nil, badIE(causeMandatoryIEIncorrect, "/eapPayload", "not an EAP packet in base64")
	}
	return b, nil
}

// eapStep takes one EAP-Response and returns the next EAP packet with the
// result. An error leaves the session as it was.
func (s *Server) eapStep(r *http.Request, c *authContext, payload []byte, link string) (*eapAnswer, error) {
	e := c.eap
	if payload == nil {
		// TS 29.509 table 6.1.3.4.3.1-3: a 200 with the result of the
		// authentication, which cannot be a success.
		return s.eapFailure(r, c, errors.New("no EAP packet from the UE")), nil
	}
	resp, err := eapaka.Parse(payload)
	if err != nil {
		return nil, badIE(causeMandatoryIEIncorrect, "/eapPayload", err.Error())
	}
	// RFC 3748 §4.1: a Response with another Identifier than that of the
	// Request, or with a Type that is neither the same nor a Nak, is silently
	// discarded. HTTP needs an answer: the session stays, the AMF gets a 400.
	if resp.ID != e.id() {
		return nil, badIE(causeMandatoryIEIncorrect, "/eapPayload", "identifier is not that of the last EAP-Request")
	}
	if resp.Type != eapaka.TypeAKAPrime && resp.Type != eapaka.TypeNak {
		return nil, badIE(causeMandatoryIEIncorrect, "/eapPayload", "type is not EAP-AKA'")
	}
	if e.notified {
		// RFC 4187 §6.3.3: EAP-Failure after the notification round, whatever
		// is in the response.
		return s.eapFailure(r, c, nil), nil
	}
	if resp.Type == eapaka.TypeNak {
		// RFC 3748 §5.3.1: the UE does not want EAP-AKA'. There is no other one.
		// RFC 4187 §6.3.3 limits EAP-Failure to three cases within EAP-AKA; here
		// the method has not started.
		return s.eapFailure(r, c, errors.New("the UE does not accept EAP-AKA'")), nil
	}

	subtype, err := resp.Decode()
	if err != nil {
		return s.eapNotify(r, c, err, link), nil
	}
	switch subtype {
	case eapaka.SubtypeChallenge:
		if err := resp.CheckChallengeResponse(e.kAut, e.xres); err != nil {
			return s.eapNotify(r, c, err, link), nil
		}
		return s.eapSuccess(c), nil
	case eapaka.SubtypeSynchronizationFailure:
		return s.eapResync(r, c, resp, link)
	case eapaka.SubtypeAuthenticationReject:
		return s.eapFailure(r, c, errors.New("the UE does not accept AUTN")), nil // RFC 4187 §6.3.3
	case eapaka.SubtypeClientError:
		return s.eapFailure(r, c, errors.New("the UE reports a client error")), nil // RFC 4187 §6.3.3
	}
	return s.eapNotify(r, c, errors.New("unexpected subtype"), link), nil // RFC 4187 §6.3.2
}

// eapSuccess is TS 33.501 §6.1.3.1 steps 8 and 10. The caller reports the result
// to the UDM.
func (s *Server) eapSuccess(c *authContext) *eapAnswer {
	c.outcome, c.when = outcomeMatched, s.now()
	a := &eapAnswer{
		EapPayload: base64.StdEncoding.EncodeToString(eapaka.Success(c.eap.id())),
		Kseaf:      hex.EncodeToString(crypto.KSEAF(c.eap.kausf, c.key.snn)),
		AuthResult: "AUTHENTICATION_SUCCESS",
	}
	if c.eap.sendSUPI {
		// Step 10: the SUPI is there "if the AUSF received a SUCI".
		a.SUPI = c.key.supi
	}
	c.eap.finish()
	return a
}

// eapFailure ends the session with EAP-Failure. why is nil if the failure is
// reported already.
func (s *Server) eapFailure(r *http.Request, c *authContext, why error) *eapAnswer {
	if why != nil {
		s.failed(r, c, zap.Error(why))
	}
	a := &eapAnswer{
		EapPayload: base64.StdEncoding.EncodeToString(eapaka.Failure(c.eap.id())),
		AuthResult: "AUTHENTICATION_FAILURE",
	}
	c.eap.finish()
	return a
}

// eapNotify is for an error that the server finds: RFC 4187 §6.3.2, it "MUST"
// first send a notification, and EAP-Failure after the response to that. The
// result is known here, and is reported now: the UE may never answer.
func (s *Server) eapNotify(r *http.Request, c *authContext, why error, link string) *eapAnswer {
	s.failed(r, c, zap.Error(why))
	c.eap.request, c.eap.notified = eapaka.Notification(c.eap.id()+1, eapaka.GeneralFailure), true
	return c.eap.ongoing(link)
}

// eapResync gets a new vector after a synchronisation failure and sends a new
// challenge (RFC 4187 §6.3.1, TS 33.501 §6.1.3.3.2).
func (s *Server) eapResync(r *http.Request, c *authContext, resp *eapaka.Response, href string) (*eapAnswer, error) {
	e := c.eap
	auts, err := resp.AUTS()
	if err != nil {
		return s.eapNotify(r, c, err, href), nil
	}
	if e.resyncs >= maxResyncs {
		return s.eapNotify(r, c, errors.New("synchronisation failure again"), href), nil
	}
	av, err := s.udm.generateAuthData(detached(r), c.key.supi, authInfoRequest{
		ServingNetworkName:    c.key.snn,
		AUSFInstanceID:        s.cfg.NFInstanceID,
		ResynchronizationInfo: &resyncInfo{Rand: hex.EncodeToString(e.rand), Auts: hex.EncodeToString(auts)},
		CellCagInfo:           e.cellCagInfo,
	})
	if err != nil {
		return nil, err // the AMF can send the same again
	}
	if av.authType != authTypeEAPAKAPrime {
		// §6.1.3.3.2: the vector is for "the authentication method applicable for
		// the user". That can be another one now, but not in this EAP session.
		return s.eapNotify(r, c, errors.New("the UDM changed the authentication method"), href), nil
	}
	if err := e.challenge(e.id()+1, av, c.key.snn); err != nil {
		return nil, err
	}
	e.resyncs++
	c.udm = av.udm
	s.log.Info("ausf: new challenge after a synchronisation failure", zap.String("supi", c.key.supi), zap.String("snn", c.key.snn))
	return e.ongoing(href), nil
}

// ongoing is TS 29.509 §5.2.2.2.3.2 step 4a: the next EAP-Request, with a link
// for its response.
func (e *eapSession) ongoing(href string) *eapAnswer {
	return &eapAnswer{
		EapPayload: base64.StdEncoding.EncodeToString(e.request),
		Links:      map[string]link{"eap-session": {Href: href}},
		AuthResult: "AUTHENTICATION_ONGOING",
	}
}

// finish ends the session and drops the keys. The answer stays for a repeated
// POST, until the context expires.
func (e *eapSession) finish() {
	e.done = true
	e.rand, e.xres, e.kAut, e.kausf = nil, nil, nil, nil
}
