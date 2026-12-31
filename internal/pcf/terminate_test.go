package pcf

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// fakeAF gives these answers in turn, then the last one again. status 0 is
// no answer.
type fakeAF struct {
	mu      sync.Mutex
	answers []smfAnswer
	got     []afTerminationInfo
	paths   []string
	times   []time.Time
}

func (f *fakeAF) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var info afTerminationInfo
	json.Unmarshal(raw, &info) //nolint:errcheck // checked by its content
	f.mu.Lock()
	a := f.answers[0]
	if len(f.answers) > 1 {
		f.answers = f.answers[1:]
	}
	f.got, f.paths, f.times = append(f.got, info), append(f.paths, r.URL.Path), append(f.times, time.Now())
	f.mu.Unlock()
	if a.status == 0 {
		panic(http.ErrAbortHandler)
	}
	for k, v := range a.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(a.status)
	io.WriteString(w, a.body) //nolint:errcheck
}

func (f *fakeAF) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.got) }

func startAF(t *testing.T, answers ...smfAnswer) (*fakeAF, string) {
	t.Helper()
	f := &fakeAF{answers: answers}
	srv := httptest.NewServer(h2c.NewHandler(f, &http2.Server{}))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

// newTerminateLab has an SM policy of ueA, and the log of the PCF.
func newTerminateLab(t *testing.T, retry time.Duration) (l *n5Lab, s *Server, logs *observer.ObservedLogs, policy string) {
	t.Helper()
	l, s, _ = newN5LabServer(t)
	core, logs := observer.New(zap.InfoLevel)
	s.log = zap.New(core)
	s.smRetries = []time.Duration{retry, retry, retry}
	return l, s, logs, l.createSMPolicy(ueA, "ims", "/smf")
}

func (l *n5Lab) deleteSMPolicy(location string) {
	l.t.Helper()
	if code, _, raw := l.do(http.MethodPost, strings.TrimPrefix(location, l.pcfURL)+"/delete", "", ""); code != http.StatusNoContent {
		l.t.Fatalf("SM policy delete: %d %s", code, raw)
	}
}

func givenUp(logs *observer.ObservedLogs, id string) int {
	return logs.FilterMessageSnippet("N5 termination given up").FilterField(zap.String("app_session", id)).Len()
}

func TestTerminateRetryByAnswer(t *testing.T) {
	ok := smfAnswer{status: http.StatusNoContent}
	for name, c := range map[string]struct {
		answers  []smfAnswer
		attempts int
		givenUp  int
	}{
		"accepted":              {[]smfAnswer{ok}, 1, 0},
		"no answer, then up":    {[]smfAnswer{{}, {}, {}, ok}, 4, 0},
		"429":                   {[]smfAnswer{{status: 429}, ok}, 2, 0},
		"500":                   {[]smfAnswer{{status: 500}, ok}, 2, 0},
		"503":                   {[]smfAnswer{{status: 503}, ok}, 2, 0},
		"answer lost, then 404": {[]smfAnswer{{}, {status: 404}}, 2, 0},
		"404":                   {[]smfAnswer{{status: 404}}, 1, 0},
		"403":                   {[]smfAnswer{{status: 403}}, 1, 1},
		"400":                   {[]smfAnswer{{status: 400}}, 1, 1},
		"400 pending":           {[]smfAnswer{{status: 400, body: `{"cause":"PENDING_TRANSACTION"}`}}, 1, 1},
		"no-retry":              {[]smfAnswer{{status: 503, header: map[string]string{"3gpp-Sbi-Response-Info": "no-retry=true"}}}, 1, 1},
		"never":                 {[]smfAnswer{{status: 503}}, 4, 1},
	} {
		t.Run(name, func(t *testing.T) {
			l, _, logs, policy := newTerminateLab(t, 5*time.Millisecond)
			f, url := startAF(t, c.answers...)
			l.afURL = url
			id := l.createAppSession("mo_invite.json")
			l.deleteSMPolicy(policy)
			eventually(t, "the attempts", func() bool { return f.count() >= c.attempts })
			time.Sleep(60 * time.Millisecond) // more than one retry time
			if n := f.count(); n != c.attempts {
				t.Errorf("%d attempts, want %d", n, c.attempts)
			}
			if n := givenUp(logs, id); n != c.givenUp {
				t.Errorf("given up logged %d times, want %d", n, c.givenUp)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			for i, info := range f.got {
				if !strings.HasSuffix(f.paths[i], "/terminate") || info.TermCause != "PDU_SESSION_TERMINATION" ||
					info.ResURI != l.pcfURL+appSessionsPath+"/"+id {
					t.Errorf("attempt %d: %s %+v", i+1, f.paths[i], info)
				}
			}
		})
	}
}

// One AF that cannot be reached at all does not hold up the SMF or the
// termination at another AF.
func TestTerminateOneAFDown(t *testing.T) {
	l, _, logs, policy := newTerminateLab(t, 200*time.Millisecond)
	dead := httptest.NewServer(http.NotFoundHandler())
	l.afURL = dead.URL
	dead.Close()
	down := l.createAppSession("mo_invite.json")
	f, url := startAF(t, smfAnswer{status: http.StatusNoContent})
	l.afURL = url
	up := l.createAppSession("mo_invite.json")

	start := time.Now()
	l.deleteSMPolicy(policy)
	eventually(t, "the other AF is told", func() bool { return f.count() == 1 })
	if d := time.Since(start); d > 190*time.Millisecond {
		t.Errorf("SMF and the other AF waited %v", d)
	}
	eventually(t, "given up", func() bool { return givenUp(logs, down) == 1 })
	if n := logs.FilterMessage("pcf: send notification failed").Len(); n != 4 {
		t.Errorf("%d attempts, want 4", n)
	}
	if f.count() != 1 || givenUp(logs, up) != 0 {
		t.Errorf("the other AF: %d attempts", f.count())
	}
}

func TestTerminateRetryAfter(t *testing.T) {
	l, _, _, policy := newTerminateLab(t, time.Millisecond)
	f, url := startAF(t, smfAnswer{status: 503, header: map[string]string{"Retry-After": "1"}}, smfAnswer{status: 204})
	l.afURL = url
	l.createAppSession("mo_invite.json")
	l.deleteSMPolicy(policy)
	eventually(t, "the retry", func() bool { return f.count() == 2 })
	f.mu.Lock()
	defer f.mu.Unlock()
	if d := f.times[1].Sub(f.times[0]); d < 900*time.Millisecond {
		t.Errorf("retry after %v", d)
	}
}

func TestTerminateShutdown(t *testing.T) {
	l, s, logs, policy := newTerminateLab(t, 300*time.Millisecond)
	f, url := startAF(t, smfAnswer{status: 503})
	l.afURL = url
	id := l.createAppSession("mo_invite.json")
	l.deleteSMPolicy(policy)
	eventually(t, "first attempt", func() bool { return f.count() == 1 })
	start := time.Now()
	s.Deregister(t.Context())
	eventually(t, "given up", func() bool { return givenUp(logs, id) == 1 })
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Errorf("ended after %v", d)
	}
	time.Sleep(400 * time.Millisecond)
	if n := f.count(); n != 1 {
		t.Errorf("%d attempts, want 1", n)
	}
}
