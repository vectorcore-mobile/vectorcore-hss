package ausf

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// udmLab is an NRF that knows UDMs.
type udmLab struct {
	t   *testing.T
	nrf *httptest.Server

	mu       sync.Mutex
	profiles map[string]string // name: NFProfile
	forSUPI  []string          // names the NRF returns for a supi, nil: all
	log      []string          // requests
	status   map[string]int    // answers other than normal ones
	hang     map[string]bool
	nrfDown  bool
	nrfHangs bool
	roots    map[string]string
}

func newUDMLab(t *testing.T) *udmLab {
	l := &udmLab{t: t, profiles: map[string]string{}, status: map[string]int{}, hang: map[string]bool{}, roots: map[string]string{}}
	l.nrf = newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		hangs := l.nrfHangs
		l.mu.Unlock()
		if hangs {
			<-r.Context().Done()
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.nrfDown {
			w.WriteHeader(504)
			return
		}
		supi := r.URL.Query().Get("supi")
		l.log = append(l.log, strings.TrimSpace("nrf "+supi))
		var list []string
		for name, p := range l.profiles {
			if supi == "" || l.forSUPI == nil || strings.Contains(strings.Join(l.forSUPI, ","), name) {
				list = append(list, p)
			}
		}
		fmt.Fprintf(w, `{"validityPeriod":3600,"nfInstances":[%s]}`, strings.Join(list, ","))
	}))
	return l
}

// trackingListener can close its connections: httptest does not know those that
// became HTTP/2.
type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, c)
		l.mu.Unlock()
	}
	return c, err
}

// udm adds a UDM with this priority; it has an apiPrefix. The result stops it.
func (l *udmLab) udm(name string, priority int, info string) (stop func()) {
	h := h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, ok := strings.CutPrefix(r.URL.Path, "/"+name+"/nudm-ueau/v1/")
		if !ok {
			l.t.Errorf("%s: %s", name, r.URL.Path)
		}
		_, op, _ := strings.Cut(path, "/")
		l.mu.Lock()
		l.log = append(l.log, name+" "+r.Method+" "+op)
		status, hang := l.status[name], l.hang[name]
		l.mu.Unlock()
		if hang {
			<-r.Context().Done()
			return
		}
		switch {
		case status != 0:
			w.WriteHeader(status)
		case r.Method == "PUT":
			w.WriteHeader(204)
		case op == "auth-events":
			w.Header().Set("Location", "/x/nudm-ueau/v1/y/auth-events/"+name)
			w.WriteHeader(201)
		default:
			io.WriteString(w, goodVector(testSUPI))
		}
	}), &http2.Server{})
	srv := httptest.NewUnstartedServer(h)
	tl := &trackingListener{Listener: srv.Listener}
	srv.Listener = tl
	srv.Start()
	l.t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	if info != "" {
		info = `,"udmInfo":` + info
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roots[name] = srv.URL + "/" + name
	l.profiles[name] = fmt.Sprintf(`{"nfInstanceId":%q,"nfType":"UDM","nfStatus":"REGISTERED","priority":%d%s,"nfServices":[{"serviceName":"nudm-ueau",
		"versions":[{"apiVersionInUri":"v1"}],"scheme":"http","nfServiceStatus":"REGISTERED","apiPrefix":"/%s","ipEndPoints":[{"ipv4Address":%q,"port":%s}]}]}`,
		name, priority, info, name, u.Hostname(), u.Port())
	return func() {
		srv.Listener.Close()
		tl.mu.Lock()
		defer tl.mu.Unlock()
		for _, c := range tl.conns {
			c.Close()
		}
	}
}

func (l *udmLab) client() *sbiUDMClient {
	c := newTestClient("")
	c.discovery = sbi.NewDiscovery(c.client, l.nrf.URL, "AUSF", c.instanceID, "UDM", "nudm-ueau")
	return c
}

func (l *udmLab) set(f func()) { l.mu.Lock(); defer l.mu.Unlock(); f() }

func (l *udmLab) wantLog(what, want string) {
	l.t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if got := strings.Join(l.log, ", "); got != want {
		l.t.Errorf("%s:\n got %s\nwant %s", what, got, want)
	}
	l.log = nil
}

const gen = " POST security-information/generate-auth-data"

func (l *udmLab) vector(c *sbiUDMClient, ue string) *authVector {
	l.t.Helper()
	av, err := c.generateAuthData(context.Background(), ue, authInfoRequest{ServingNetworkName: testSNN})
	if err != nil {
		l.t.Fatal(err)
	}
	return av
}

func TestUDMFromTheNRF(t *testing.T) {
	l := newUDMLab(t)
	stopA := l.udm("a", 1, "")
	l.udm("b", 2, "")
	c := l.client()
	av := l.vector(c, testSUCI)
	l.vector(c, testSUPI)
	l.wantLog("the lowest priority, one discovery", "nrf, a"+gen+", a"+gen)
	if av.udm != l.roots["a"] {
		t.Errorf("vector from %q", av.udm)
	}

	// The result goes to the UDM of the vector, also if that is not the first.
	ev, err := c.reportResult(context.Background(), testSUPI, l.roots["b"], authEvent{})
	if err != nil || ev != (storedEvent{"b", l.roots["b"]}) {
		t.Errorf("%+v %v", ev, err)
	}
	if err := c.removeResult(context.Background(), testSUPI, ev, authEvent{}); err != nil {
		t.Error(err)
	}
	l.wantLog("report and removal", "b POST auth-events, b PUT auth-events/b")

	// a stops: the next one, and the report too, although the vector is from a.
	stopA()
	if ev, err = c.reportResult(context.Background(), testSUPI, l.roots["a"], authEvent{}); err != nil || ev.udm != l.roots["b"] {
		t.Errorf("%+v %v", ev, err)
	}
	if av := l.vector(c, testSUCI); av.udm != l.roots["b"] {
		t.Errorf("vector from %q", av.udm)
	}
	l.wantLog("a stopped", "nrf, b POST auth-events, b"+gen)

	// A removal is for the UDM that has the result, and no other.
	wantProblem(t, c.removeResult(context.Background(), testSUPI, storedEvent{"1", l.roots["a"]}, authEvent{}), 504, "UPSTREAM_SERVER_ERROR")
	l.wantLog("removal in a stopped UDM", "")
}

func TestUDMUnavailable(t *testing.T) {
	for _, status := range []int{502, 503, 504} {
		l := newUDMLab(t)
		l.udm("a", 1, "")
		l.udm("b", 2, "")
		l.status["a"] = status
		c := l.client()
		l.vector(c, testSUCI)
		l.wantLog(fmt.Sprint(status), "nrf, a"+gen+", b"+gen)
		l.set(func() { l.status["b"] = 503 })
		_, err := c.generateAuthData(context.Background(), testSUCI, authInfoRequest{})
		wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
		l.wantLog("both, the failed one last", "nrf, b"+gen+", a"+gen)
	}
	// An error of the UDM about the request is the answer.
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.udm("b", 2, "")
	l.status["a"] = 500
	_, err := l.client().generateAuthData(context.Background(), testSUCI, authInfoRequest{})
	wantProblem(t, err, 500, "AV_GENERATION_PROBLEM")
	l.wantLog("500", "nrf, a"+gen)
}

// A UDM that hangs leaves time for the next one.
func TestUDMHangs(t *testing.T) {
	t.Parallel()
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.udm("b", 2, "")
	l.hang["a"] = true
	start := time.Now()
	c := l.client()
	if av := l.vector(c, testSUCI); av.udm != l.roots["b"] || time.Since(start) > udmTimeout {
		t.Errorf("from %s after %v", av.udm, time.Since(start))
	}
	start = time.Now()
	l.vector(c, testSUCI)
	if time.Since(start) > time.Second {
		t.Error("the hanging UDM is asked first again")
	}
	// The AMF that gives up says nothing about the UDM.
	c = l.client()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := c.generateAuthData(ctx, testSUCI, authInfoRequest{}); err == nil {
		t.Error("an answer of a hanging UDM")
	}
	targets, err := c.discovery.All(context.Background())
	if err != nil || c.discovery.Order(targets)[0] != l.roots["a"] {
		t.Error("a is marked as failed")
	}
}

func TestUDMForTheUE(t *testing.T) {
	l := newUDMLab(t)
	l.udm("a", 1, `{"routingIndicators":["12"],"supiRanges":[{"start":"001010000000000","end":"001010000000009"}]}`)
	l.udm("b", 2, `{"routingIndicators":["34"],"supiRanges":[{"start":"001010000000010","end":"001010000000019"}]}`)
	c := l.client()
	for ue, want := range map[string]string{
		"suci-0-001-01-34-0-0-0000000001":           "b",
		"suci-0-001-01-0-0-0-0000000001":            "a", // default value: any
		"suci-1-a-1-34-b.example.org-12-0-0-user17": "a",
	} {
		if av := l.vector(c, ue); av.udm != l.roots[want] {
			t.Errorf("%s: %s, want %s", ue, av.udm, want)
		}
	}
	if udms, err := c.selectUDMs(context.Background(), "imsi-001010000000010"); err != nil || len(udms) != 1 || udms[0] != l.roots["b"] {
		t.Errorf("%v %v", udms, err)
	}
	_, err := c.generateAuthData(context.Background(), "suci-0-001-01-56-0-0-0000000001", authInfoRequest{})
	wantProblem(t, err, 500, "UNSPECIFIED_NF_FAILURE")

	// Only the NRF knows the SUPIs of a group.
	l = newUDMLab(t)
	l.udm("a", 1, `{"groupId":"g1"}`)
	l.udm("b", 2, `{"groupId":"g2"}`)
	l.forSUPI = []string{"b"}
	if av := l.vector(l.client(), testSUPI); av.udm != l.roots["b"] {
		t.Errorf("group: %s", av.udm)
	}
	l.wantLog("group", "nrf, nrf "+testSUPI+", b"+gen)
}

func TestNRFDown(t *testing.T) {
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.nrf.Close()
	c := l.client()
	_, err := c.generateAuthData(context.Background(), testSUCI, authInfoRequest{})
	wantProblem(t, err, 504, "UPSTREAM_SERVER_ERROR")
	// The UDM of the vector is known.
	if _, err := c.reportResult(context.Background(), testSUPI, l.roots["a"], authEvent{}); err != nil {
		t.Error(err)
	}
}

// Through an SCP, the API root of the selected UDM is in 3gpp-Sbi-Target-apiRoot
// (TS 29.500 §6.10.5.1).
func TestUDMThroughSCP(t *testing.T) {
	// 504 is what an SCP says for a UDM it cannot reach, 500 without a cause what
	// the one of Open5GS says (DEV-030).
	for _, status := range []int{504, 500} {
		testUDMThroughSCP(t, status)
	}
}

func testUDMThroughSCP(t *testing.T, status int) {
	l := newUDMLab(t)
	l.udm("a", 1, "")
	l.udm("b", 2, "")
	l.status["a"] = status
	direct := sbi.NewClient(config.SBIClientConfig{})
	scp := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := direct.NewRequest(r.Context(), r.Method, r.Header.Get("3gpp-Sbi-Target-apiRoot")+r.URL.RequestURI(), r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		resp, err := direct.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	c := l.client()
	c.client = sbi.NewClient(config.SBIClientConfig{Mode: sbi.RoutingModeSCP, SCPAddress: scp.URL})
	c.discovery = sbi.NewDiscovery(c.client, l.nrf.URL, "AUSF", c.instanceID, "UDM", "nudm-ueau")
	if av := l.vector(c, testSUCI); av.udm != l.roots["b"] {
		t.Errorf("vector from %q", av.udm)
	}
	l.wantLog("through the SCP", "nrf, a"+gen+", b"+gen)
}

// A 500 with a cause is from the UDM, also through an SCP; without an SCP every
// 500 is.
func TestUDMAnswerUnavailable(t *testing.T) {
	for _, tc := range []struct {
		status   int
		body     string
		indirect bool
		want     bool
	}{
		{500, `{"status":500,"title":"server callback error"}`, true, true},
		{500, `{"status":500,"cause":"AV_GENERATION_PROBLEM"}`, true, false},
		{500, `{"status":500}`, false, false},
		{504, `{"cause":"TARGET_NF_NOT_REACHABLE"}`, true, true},
		{404, "", true, false},
	} {
		a := &udmAnswer{status: tc.status, body: []byte(tc.body), indirect: tc.indirect}
		if a.unavailable() != tc.want {
			t.Errorf("%+v: %v", tc, !tc.want)
		}
	}
}

// The whole AUSF with discovery and tokens, and our UDM.
func TestEndToEndDiscovery(t *testing.T) {
	nrf := newTestNRF(t)
	e := newE2EWith(t, func(u *config.UDMConfig, a *config.AUSFConfig) {
		u.OAuth2Enabled, u.NRFPublicKeyFile = true, nrf.keyFile
		a.OAuth2Enabled, a.NRFAddress = true, nrf.url
	})
	e.withoutTokenCheck()
	c := e.ausfServer.udm.(*sbiUDMClient)
	u, _ := url.Parse(c.apiRoot)
	disc := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"validityPeriod": 60, "nfInstances": []any{map[string]any{"nfInstanceId": "u", "nfType": "UDM", "nfStatus": "REGISTERED",
			"nfServices": []any{map[string]any{"serviceName": "nudm-ueau", "scheme": "http", "nfServiceStatus": "REGISTERED", "versions": []any{map[string]any{"apiVersionInUri": "v1"}},
				"ipEndPoints": []any{map[string]any{"ipv4Address": u.Hostname(), "port": json.Number(u.Port())}}}}}}})
	}))
	c.apiRoot, c.discovery = "", sbi.NewDiscovery(c.client, disc.URL, "AUSF", c.instanceID, "UDM", "nudm-ueau")
	ch := e.challenge(testSUCI, nil)
	e.confirmOK(ch, testSUPI)
	if code, _, _ := e.call("DELETE", ch.href, nil); code != http.StatusNoContent {
		t.Errorf("DELETE: %d", code)
	}
	if len(e.events) != 2 {
		t.Errorf("events at the UDM: %q", e.events)
	}
}
