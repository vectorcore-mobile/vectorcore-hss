package ausf

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// While the NRF hangs, those that wait for the token of another request do not
// blame the UDM.
func TestWaitForTokenIsNotTheUDM(t *testing.T) {
	l := newUDMLab(t)
	l.udm("a", 1, "")
	hang := newH2CServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	c := l.client()
	c.tokens = sbi.NewTokenClient(c.client, hang.URL, "AUSF", c.instanceID)
	first, stop := context.WithCancel(context.Background())
	defer stop()
	go c.generateAuthData(first, testSUCI, authInfoRequest{})
	time.Sleep(100 * time.Millisecond)
	_, err := c.attempt(withDeadline(t, 200*time.Millisecond), 1, l.roots["a"], udmRequest{method: "POST", ueID: testSUCI, path: "/x"})
	if _, ok := err.(errUDMUnreachable); ok || err == nil {
		t.Errorf("the UDM is blamed: %v", err)
	}
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
}

func withDeadline(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// The same for the wait for the discovery of another request.
func TestWaitForDiscovery(t *testing.T) {
	hang := newH2CServer(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	c := newTestClient("")
	c.discovery = sbi.NewDiscovery(c.client, hang.URL, "AUSF", c.instanceID, "UDM", "nudm-ueau")
	first, stop := context.WithCancel(context.Background())
	defer stop()
	go c.discovery.All(first)
	time.Sleep(100 * time.Millisecond)
	_, err := c.selectUDMs(withDeadline(t, 200*time.Millisecond), testSUCI)
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
}

// A UDM and the NRF are down: the list is still valid, so the other UDM is used.
func TestUDMAndNRFDown(t *testing.T) {
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.udm("b", 2, "")
	l.status["a"] = 503
	c := l.client()
	l.vector(c, testSUCI)
	l.set(func() { l.nrfDown = true })
	for range 2 {
		if av, err := c.generateAuthData(context.Background(), testSUCI, authInfoRequest{}); err != nil || av.udm != l.roots["b"] {
			t.Errorf("%v %v", av, err)
		}
	}
}

// The same with an NRF that hangs: there is time left for the other UDM.
func TestUDMDownAndNRFHangs(t *testing.T) {
	t.Parallel()
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.udm("b", 2, "")
	l.status["a"] = 503
	c := l.client()
	l.vector(c, testSUCI)
	l.set(func() { l.nrfHangs = true })
	if av := l.vector(c, testSUCI); av.udm != l.roots["b"] {
		t.Errorf("from %q", av.udm)
	}
	start := time.Now()
	l.vector(c, testSUCI)
	if time.Since(start) > time.Second {
		t.Error("the hanging NRF is asked for each request")
	}
}

func TestReportTriesThree(t *testing.T) {
	l := newUDMLab(t)
	for i, n := range []string{"a", "b", "c", "d", "e"} {
		l.udm(n, i, "")
		l.status[n] = 503
	}
	_, err := l.client().reportResult(context.Background(), testSUPI, l.roots["e"], authEvent{})
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
	l.wantLog("report", "e POST auth-events, nrf, a POST auth-events, b POST auth-events")
}
