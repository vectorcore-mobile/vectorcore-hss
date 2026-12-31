package pcf

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

type smfAnswer struct {
	status int // 0: no answer, the stream is reset
	header map[string]string
	body   string
	block  chan struct{} // answer only when closed
}

// fakeSMF gives these answers in turn, then 204. What it accepts it applies,
// as an SMF does.
type fakeSMF struct {
	mu      sync.Mutex
	answers []smfAnswer
	got     []map[string]*pccRule
	times   []time.Time
	rules   map[string]string // rule ID → flowStatus of its traffic control
	busy    atomic.Int32
	overlap atomic.Bool
}

func (f *fakeSMF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.busy.Add(1) > 1 {
		f.overlap.Store(true)
	}
	defer f.busy.Add(-1)
	raw, _ := io.ReadAll(r.Body)
	var n struct {
		SmPolicyDecision struct {
			PccRules      map[string]*pccRule
			TraffContDecs map[string]*trafficControlData
		}
	}
	if err := json.Unmarshal(raw, &n); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	a := smfAnswer{status: http.StatusNoContent}
	if len(f.answers) > 0 {
		a, f.answers = f.answers[0], f.answers[1:]
	}
	f.got = append(f.got, n.SmPolicyDecision.PccRules)
	f.times = append(f.times, time.Now())
	if a.status == http.StatusNoContent {
		for id, rule := range n.SmPolicyDecision.PccRules {
			if rule == nil {
				delete(f.rules, id)
			} else {
				f.rules[id] = n.SmPolicyDecision.TraffContDecs[id].FlowStatus
			}
		}
	}
	f.mu.Unlock()
	if a.block != nil {
		<-a.block
	}
	if a.status == 0 {
		panic(http.ErrAbortHandler)
	}
	for k, v := range a.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(a.status)
	io.WriteString(w, a.body) //nolint:errcheck
}

func (f *fakeSMF) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.got) }

func (f *fakeSMF) has() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.rules) }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not in 5 s: " + what)
		}
	}
}

// newRetryLab has an SM policy of ueA with an SMF that gives these answers.
func newRetryLab(t *testing.T, retry time.Duration, answers ...smfAnswer) (l *n5Lab, s *Server, f *fakeSMF, policy string) {
	t.Helper()
	l, s, _ = newN5LabServer(t)
	s.smRetries = []time.Duration{retry, retry, retry}
	f = &fakeSMF{answers: answers, rules: map[string]string{}}
	srv := httptest.NewServer(h2c.NewHandler(f, &http2.Server{}))
	t.Cleanup(srv.Close)
	l.smfURL = srv.URL
	return l, s, f, path.Base(l.createSMPolicy(ueA, "ims", "/smf"))
}

func (s *Server) idle(policy string) bool {
	s.updMu.Lock()
	defer s.updMu.Unlock()
	return s.smUpdates[policy] == nil
}

func (l *n5Lab) deleteAppSession(id string) {
	l.t.Helper()
	if code, _, raw := l.do(http.MethodPost, appSessionsPath+"/"+id+"/delete", "", ""); code != http.StatusNoContent {
		l.t.Fatalf("delete: %d %s", code, raw)
	}
}

func TestSMUpdateRetryByAnswer(t *testing.T) {
	const ms = time.Millisecond
	for name, c := range map[string]struct {
		a        smfAnswer
		attempts int // with one such answer
		kept     bool
	}{
		"no answer":           {smfAnswer{}, 2, false},
		"500":                 {smfAnswer{status: 500}, 2, false},
		"503":                 {smfAnswer{status: 503}, 2, false},
		"504":                 {smfAnswer{status: 504}, 2, false},
		"429":                 {smfAnswer{status: 429}, 2, false},
		"pending":             {smfAnswer{status: 400, body: `{"error":{"cause":"PENDING_TRANSACTION"}}`}, 2, false},
		"pending, no error":   {smfAnswer{status: 400, body: `{"cause":"PENDING_TRANSACTION"}`}, 2, false},
		"PCC_RULE_EVENT":      {smfAnswer{status: 400, body: `{"error":{"cause":"PCC_RULE_EVENT"}}`}, 1, false},
		"400 without a cause": {smfAnswer{status: 400}, 1, false},
		"404":                 {smfAnswer{status: 404}, 1, false},
		"no-retry":            {smfAnswer{status: 503, header: map[string]string{"3gpp-Sbi-Response-Info": "context-transferred=false; no-retry=true"}}, 1, true},
		"no-retry false":      {smfAnswer{status: 503, header: map[string]string{"3gpp-Sbi-Response-Info": "no-retry=false"}}, 2, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l, s, f, policy := newRetryLab(t, 5*ms, c.a)
			l.createAppSession("mo_invite.json")
			if c.kept {
				time.Sleep(50 * ms)
				if s.idle(policy) {
					t.Error("the rule is forgotten")
				}
			} else {
				eventually(t, "all settled", func() bool { return s.idle(policy) })
			}
			time.Sleep(30 * ms)
			if n := f.count(); n != c.attempts {
				t.Errorf("%d attempts, want %d", n, c.attempts)
			}
			if want := c.attempts - 1; f.has() != want {
				t.Errorf("the SMF has %d rules, want %d", f.has(), want)
			}
		})
	}
}

// The limit; then the next change takes the rest along.
func TestSMUpdateLimit(t *testing.T) {
	down := smfAnswer{status: 503}
	l, s, f, policy := newRetryLab(t, 5*time.Millisecond, down, down, down, down)
	first := l.createAppSession("mo_invite.json")
	eventually(t, "given up", func() bool {
		s.updMu.Lock()
		defer s.updMu.Unlock()
		return f.count() == 4 && !s.smUpdates[policy].running
	})
	time.Sleep(40 * time.Millisecond)
	if n := f.count(); n != 4 {
		t.Fatalf("%d attempts, want 1 and 3 retries", n)
	}
	l.createAppSession("mo_invite.json")
	if n := f.has(); n != 2 || f.count() != 5 {
		t.Errorf("the SMF has %d rules after %d attempts, want 2 after 5", n, f.count())
	}
	l.deleteAppSession(first)
	if n := f.has(); n != 1 || !s.idle(policy) {
		t.Errorf("%d rules, want 1", n)
	}
}

// The call ends before the retry: the retry removes the rule.
func TestSMUpdateCallEndsBeforeRetry(t *testing.T) {
	block := make(chan struct{})
	l, s, f, policy := newRetryLab(t, time.Hour, smfAnswer{status: 503}, smfAnswer{status: 503, block: block})
	id := l.createAppSession("mo_invite.json") // answered after the first attempt, not after the retry in an hour
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		l.deleteAppSession(id) // wakes the retry
	}()
	eventually(t, "second attempt", func() bool { return f.count() == 2 })
	close(block)
	<-ended
	l.createAppSession("mo_invite.json")
	eventually(t, "all settled", func() bool { return s.idle(policy) })
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, want := range []int{0, 1, 1} { // attempt → rules sent as null
		nulls := 0
		for _, r := range f.got[i] {
			if r == nil {
				nulls++
			}
		}
		if nulls != want {
			t.Errorf("attempt %d: %d removals, want %d: %v", i+1, nulls, want, f.got[i])
		}
	}
	if len(f.rules) != 1 {
		t.Errorf("the SMF has %v, want the second call only", f.rules)
	}
}

// The call changes during the attempt that fails: the new state is sent at
// once, not the old one.
func TestSMUpdateCallChangesDuringAttempt(t *testing.T) {
	block := make(chan struct{})
	l, s, f, policy := newRetryLab(t, time.Hour, smfAnswer{status: 204}, smfAnswer{status: 503, block: block})
	id := l.createAppSession("mo_invite.json")
	patch := func(status string) {
		body := fmt.Sprintf(`{"ascReqData":{"medComponents":{"0":{"medSubComps":{"0":{"fStatus":%q}}}}}}`, status)
		if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", body); code != http.StatusOK {
			t.Errorf("PATCH: %d %s", code, raw)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() { patch("DISABLED") })
	eventually(t, "second attempt", func() bool { return f.count() == 2 })
	wg.Go(func() { patch("ENABLED-UPLINK") })
	eventually(t, "the change is stored", func() bool {
		s.updMu.Lock()
		defer s.updMu.Unlock()
		return s.smUpdates[policy].changed
	})
	close(block)
	wg.Wait()
	eventually(t, "all settled", func() bool { return s.idle(policy) })
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, status := range f.rules {
		if status != "ENABLED-UPLINK" {
			t.Errorf("%s: %s", id, status)
		}
	}
	if len(f.got) != 3 || len(f.rules) != 1 {
		t.Errorf("%d attempts, %d rules, want 3 and 1", len(f.got), len(f.rules))
	}
}

func TestSMUpdateStops(t *testing.T) {
	for _, what := range []string{"policy deleted", "shutdown"} {
		t.Run(what, func(t *testing.T) {
			l, s, f, policy := newRetryLab(t, 100*time.Millisecond, smfAnswer{status: 503})
			l.createAppSession("mo_invite.json")
			if what == "shutdown" {
				s.Deregister(t.Context())
				s.Deregister(t.Context())
			} else if code, _, _ := l.do(http.MethodPost, "/npcf-smpolicycontrol/v1/sm-policies/"+policy+"/delete", "", ""); code != http.StatusNoContent {
				t.Fatal(code)
			} else if !s.idle(policy) {
				t.Error("still there")
			}
			time.Sleep(250 * time.Millisecond)
			if n := f.count(); n != 1 {
				t.Errorf("%d attempts, want 1", n)
			}
		})
	}
}

// The AF closes its request while the SMF is busy: the update goes on.
func TestSMUpdateAFGone(t *testing.T) {
	block := make(chan struct{})
	l, s, f, policy := newRetryLab(t, 5*time.Millisecond, smfAnswer{status: 503, block: block})
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.pcfURL+appSessionsPath, strings.NewReader(l.fixture("mo_invite.json")))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	failed := make(chan error, 1)
	go func() {
		_, err := l.client.Do(req)
		failed <- err
	}()
	eventually(t, "first attempt", func() bool { return f.count() == 1 })
	cancel()
	if <-failed == nil {
		t.Fatal("the request of the AF did not fail")
	}
	close(block)
	eventually(t, "the rule is at the SMF", func() bool { return f.has() == 1 && s.idle(policy) })
}

// Retry-After counts instead of our own times, also for a new change, which
// does not make the AF wait.
func TestSMUpdateRetryAfter(t *testing.T) {
	l, s, f, policy := newRetryLab(t, time.Millisecond, smfAnswer{status: 503, header: map[string]string{"Retry-After": "1"}})
	l.createAppSession("mo_invite.json")
	start := time.Now()
	l.createAppSession("mo_invite.json")
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("the AF waited %v", d)
	}
	eventually(t, "all settled", func() bool { return s.idle(policy) })
	if n := f.count(); n != 2 || f.has() != 2 {
		t.Fatalf("%d attempts, %d rules", n, f.has())
	}
	if d := f.times[1].Sub(f.times[0]); d < 900*time.Millisecond {
		t.Errorf("retry after %v", d)
	}
}

// Many changes at the same time: one update after the other, none lost.
func TestSMUpdateParallelChanges(t *testing.T) {
	l, s, f, policy := newRetryLab(t, time.Millisecond, smfAnswer{status: 503}, smfAnswer{}, smfAnswer{status: 204}, smfAnswer{status: 500})
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			id := l.createAppSession("mo_invite.json")
			if i%3 == 0 {
				l.deleteAppSession(id)
			}
		})
	}
	wg.Wait()
	eventually(t, "all settled", func() bool { return s.idle(policy) })
	if n := f.has(); n != 20 {
		t.Errorf("the SMF has %d rules, want 20", n)
	}
	if f.overlap.Load() {
		t.Error("two updates at the same time")
	}
	for _, m := range f.got {
		if len(m) > maxRulesPerUpdate {
			t.Errorf("%d rules in one update", len(m))
		}
	}
}

func TestSMUpdateLimitsRemovals(t *testing.T) {
	_, s, _, policy := newRetryLab(t, time.Millisecond)
	s.appSessions["a"] = &appSession{SMPolicyID: policy, Rules: map[string]appRule{"live": {}}}
	u := &smUpdate{rules: map[string]bool{"live": true}}
	for i := range 2 * maxUnconfirmed {
		u.rules[fmt.Sprint(i)] = true
	}
	s.limitUnconfirmed(policy, u)
	if len(u.rules) != maxUnconfirmed || !u.rules["live"] {
		t.Errorf("%d rules left, live %v", len(u.rules), u.rules["live"])
	}
}

func TestReadCallbackResult(t *testing.T) {
	date := time.Now().Add(20 * time.Second).UTC().Format(http.TimeFormat)
	for h, want := range map[string][2]time.Duration{
		"": {0, 0}, "7": {7 * time.Second, 7 * time.Second}, "-3": {0, 0}, "soon": {0, 0}, "99999999999999999999": {0, 0},
		date: {18 * time.Second, 20 * time.Second},
	} {
		a := readCallbackResult(&http.Response{StatusCode: 503, Header: http.Header{"Retry-After": {h}}}, []byte("no JSON"))
		if a.retryAfter < want[0] || a.retryAfter > want[1] || a.next() != updateRetry {
			t.Errorf("%q: %+v", h, a)
		}
	}
}
