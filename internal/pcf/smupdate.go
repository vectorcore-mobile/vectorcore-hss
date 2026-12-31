package pcf

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// The updates of the N5 rules at the SMF, with retries: TS 29.513 §9.2 item 3,
// "if the policy association on the NF consumer still needs to be updated, the
// NF producer shall retry the request", and TS 29.500 §5.2.8, "The number of
// retry shall be limited". The specifications give no numbers; the operator
// chose these.
var smUpdateRetries = []time.Duration{time.Second, 3 * time.Second, 10 * time.Second}

const (
	maxRetryAfter = 30 * time.Second
	// How long an AF waits for the answer of the SMF.
	smUpdateWait = 10 * time.Second
	// Rules in one update. Open5GS (v2.8.0) ignores those after the eighth,
	// removals too (OGS_MAX_NUM_OF_PCC_RULE), and answers 204.
	maxRulesPerUpdate = 8
	// Removals kept for an SMF that does not answer.
	maxUnconfirmed = 256
)

// smUpdate is what the SMF of one SM policy still has to be told. Only its
// goroutine (sendSMUpdates) sends, so the updates are in order.
type smUpdate struct {
	rules   map[string]bool // IDs of rules that the SMF has not confirmed
	changed bool            // a rule was added since the last attempt began
	running bool
	backoff bool          // the SMF said when to come back
	wake    chan struct{} // a new change: do not wait for the next retry
	gone    chan struct{} // closed: the SM policy was deleted
	waiters []chan struct{}
}

// updateSMF tells the SMF about changed or removed rules, and returns after
// the first attempt; retries go on in the background. It does not depend on
// the request of the AF, which may end earlier.
func (s *Server) updateSMF(ctx context.Context, smPolicyID string, ruleIDs []string) {
	if len(ruleIDs) == 0 {
		return
	}
	s.updMu.Lock()
	// handleSMPolicyDelete deletes the policy first, then calls forgetSMUpdates.
	if _, ok := s.getAssociation(smPolicyID); !ok {
		s.updMu.Unlock()
		return
	}
	u := s.smUpdates[smPolicyID]
	if u == nil {
		u = &smUpdate{rules: map[string]bool{}, wake: make(chan struct{}, 1), gone: make(chan struct{})}
		s.smUpdates[smPolicyID] = u
	}
	for _, id := range ruleIDs {
		u.rules[id] = true
	}
	u.changed = true
	if u.backoff {
		s.updMu.Unlock()
		return // it goes with the next retry
	}
	done := make(chan struct{})
	u.waiters = append(u.waiters, done)
	if u.running {
		select {
		case u.wake <- struct{}{}:
		default:
		}
	} else {
		u.running = true
		go s.sendSMUpdates(smPolicyID, u)
	}
	s.updMu.Unlock()

	t := time.NewTimer(smUpdateWait)
	defer t.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-t.C:
	}
}

// forgetSMUpdates ends the retries for an SM policy that was deleted.
func (s *Server) forgetSMUpdates(smPolicyID string) {
	s.updMu.Lock()
	defer s.updMu.Unlock()
	if u := s.smUpdates[smPolicyID]; u != nil {
		close(u.gone)
		delete(s.smUpdates, smPolicyID)
	}
}

// sendSMUpdates runs until the SMF has confirmed all, or the retries are used
// up. What is left then goes with the next change.
func (s *Server) sendSMUpdates(smPolicyID string, u *smUpdate) {
	log := s.log.With(zap.String("sm_policy", smPolicyID))
	retries := 0
	for {
		s.updMu.Lock()
		assoc, ok := s.getAssociation(smPolicyID)
		if !ok || len(u.rules) == 0 {
			if ok {
				delete(s.smUpdates, smPolicyID)
			}
			u.stop()
			s.updMu.Unlock()
			return
		}
		ids := make([]string, 0, len(u.rules))
		for id := range u.rules {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		ids = ids[:min(len(ids), maxRulesPerUpdate)]
		// Before the rules are read: a change after this puts its rules here
		// again.
		for _, id := range ids {
			delete(u.rules, id)
		}
		u.changed, u.backoff = false, false
		select {
		case <-u.wake: // that change is in this attempt
		default:
		}
		s.updMu.Unlock()

		a := s.notifySMPolicy(context.Background(), notificationTarget(assoc.Context.NotificationURI, "update"), smPolicyDeltaNotification{
			ResourceURI:      assoc.ResourceURI,
			SmPolicyDecision: s.currentRules(smPolicyID, ids),
		})
		switch a.next() {
		case updateDone, updateRefused:
			if retries > 0 && a.ok() {
				log.Info("pcf: the SMF has the SM policy update now", zap.Int("retries", retries))
			}
			retries = 0
			continue
		case updateGiveUp:
			retries = len(s.smRetries)
		}

		s.updMu.Lock()
		for _, id := range ids {
			u.rules[id] = true
		}
		if u.changed { // not sent yet, so it has its own attempts
			retries = 0
		}
		if retries >= len(s.smRetries) {
			s.limitUnconfirmed(smPolicyID, u)
			u.stop()
			s.updMu.Unlock()
			log.Warn("pcf: SM policy update given up, the SMF does not have the present N5 rules; they go with the next change",
				zap.Strings("rules", ids))
			return
		}
		wait := s.smRetries[retries]
		if a.retryAfter > 0 {
			wait, u.backoff = min(a.retryAfter, maxRetryAfter), true
		}
		if u.changed && !u.backoff {
			wait = 0
		} else {
			u.release()
		}
		retries++
		wake := u.wake
		if u.backoff {
			wake = nil
		}
		s.updMu.Unlock()

		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-wake:
			retries = 0
		case <-u.gone:
		case <-s.stopped:
			// The shutdown: no more retries.
			t.Stop()
			s.updMu.Lock()
			u.stop()
			s.updMu.Unlock()
			return
		}
		t.Stop()
	}
}

// release lets the AFs go. With updMu held.
func (u *smUpdate) release() {
	for _, c := range u.waiters {
		close(c)
	}
	u.waiters = nil
}

// stop marks the end of sendSMUpdates. With updMu held.
func (u *smUpdate) stop() {
	u.running, u.backoff = false, false
	select {
	case <-u.wake: // for a run that has ended
	default:
	}
	u.release()
}

// limitUnconfirmed drops removals above the limit: an AF could make them grow
// without end while the SMF is away. With updMu held.
func (s *Server) limitUnconfirmed(smPolicyID string, u *smUpdate) {
	if len(u.rules) <= maxUnconfirmed {
		return
	}
	present := s.appRulesOf(smPolicyID)
	for id := range u.rules {
		if _, ok := present[id]; !ok && len(u.rules) > maxUnconfirmed {
			delete(u.rules, id)
		}
	}
}

// appRulesOf returns the rules of the app sessions bound to an SM policy.
func (s *Server) appRulesOf(smPolicyID string) map[string]appRule {
	rules := map[string]appRule{}
	s.appMu.Lock()
	defer s.appMu.Unlock()
	for _, sess := range s.appSessions {
		if sess.SMPolicyID == smPolicyID {
			for id, r := range sess.Rules {
				rules[id] = r
			}
		}
	}
	return rules
}

// currentRules is the update for these rules as they are now, removed ones as
// null. A retry must not send the old message again: the call may have changed
// or ended. It is safe to send twice, if an answer got lost.
func (s *Server) currentRules(smPolicyID string, ids []string) *smPolicyDecisionDelta {
	present := s.appRulesOf(smPolicyID)
	delta := &smPolicyDecisionDelta{
		PccRules:      map[string]*pccRule{},
		QosDecs:       map[string]*qosDecision{},
		TraffContDecs: map[string]*trafficControlData{},
	}
	for _, id := range ids {
		if r, ok := present[id]; ok {
			delta.PccRules[id], delta.QosDecs[r.QoS.QosID], delta.TraffContDecs[r.TC.TcID] = &r.PCC, &r.QoS, &r.TC
		} else {
			// buildAppRules gives all three the same ID.
			delta.PccRules[id], delta.QosDecs[id], delta.TraffContDecs[id] = nil, nil, nil
		}
	}
	return delta
}

// callbackResult is the outcome of one attempt; status 0 is no answer.
type callbackResult struct {
	status     int
	cause      string
	noRetry    bool
	retryAfter time.Duration
}

func (a callbackResult) ok() bool { return a.status >= 200 && a.status < 300 }

type updateStep int

const (
	updateDone updateStep = iota
	updateRetry
	updateRefused // it would be refused again
	updateGiveUp  // no retry, but the next change may take it along
)

func (a callbackResult) next() updateStep {
	switch {
	case a.ok():
		return updateDone
	case a.noRetry:
		// TS 29.500 §6.10.8.1: "should not retry the request at the original
		// HTTP server instance or at any other".
		return updateGiveUp
	case a.status == 0, a.status == http.StatusTooManyRequests, a.status >= 500,
		// TS 29.513 §9.2: the SMF has an ongoing transaction on the policy.
		a.status == http.StatusBadRequest && a.cause == "PENDING_TRANSACTION":
		// Any 5xx: TS 29.500 §5.2.7.3 leaves the error handling to us, and
		// the Open5GS SCP (v2.8.0) answers 500 if it cannot reach the SMF.
		return updateRetry
	default:
		// §5.2.7.3, 4xx: "make correction before resending. Otherwise, stop";
		// 404 is an SMF without the session. TS 29.512 §5.7: PCC_RULE_EVENT
		// "should not be attempted again".
		return updateRefused
	}
}

func readCallbackResult(resp *http.Response, body []byte) callbackResult {
	a := callbackResult{status: resp.StatusCode}
	// TS 29.500 §5.2.3.2, 3gpp-Sbi-Response-Info: name=value; name=value
	for _, h := range resp.Header.Values("3gpp-Sbi-Response-Info") {
		for _, p := range strings.FieldsFunc(h, func(r rune) bool { return r == ';' || r == ',' }) {
			name, value, _ := strings.Cut(p, "=")
			if strings.EqualFold(strings.TrimSpace(name), "no-retry") && strings.EqualFold(strings.TrimSpace(value), "true") {
				a.noRetry = true
			}
		}
	}
	if h := strings.TrimSpace(resp.Header.Get("Retry-After")); h != "" {
		if n, err := strconv.ParseUint(h, 10, 31); err == nil {
			a.retryAfter = time.Duration(n) * time.Second
		} else if t, err := http.ParseTime(h); err == nil {
			a.retryAfter = max(time.Until(t), 0)
		}
	}
	// ProblemDetails, or ErrorReport with one in "error" (TS 29.512 §4.2.3.2).
	var p struct {
		Cause string `json:"cause"`
		Error struct {
			Cause string `json:"cause"`
		} `json:"error"`
	}
	if !a.ok() && json.Unmarshal(body, &p) == nil {
		if a.cause = p.Error.Cause; a.cause == "" {
			a.cause = p.Cause
		}
	}
	return a
}

// smUpdateOptions are those of a request to {notificationUri}/update.
var smUpdateOptions = sbi.RequestOptions{
	// The callback in the OpenAPI file of TS 29.512.
	Callback: "Npcf_SMPolicyControl_SmPolicyUpdateNotification",
	// TS 29.500 §6.10.3.2: "should include at least the target NF type".
	// The Open5GS SCP (v2.8.0) answers 500 to a type without a service of
	// TS 29.510 table 6.1.6.3.11-1; this is the one of every SMF.
	TargetNFType:      "SMF",
	TargetServiceName: "nsmf-pdusession",
}
