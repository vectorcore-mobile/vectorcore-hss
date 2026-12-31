package sbi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
)

// fakeNRF records the requests and answers with reply.
type fakeNRF struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string // method, path and, for a DELETE, the body
	reply func(w http.ResponseWriter, r *http.Request)
}

func newFakeNRF(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) *fakeNRF {
	f := &fakeNRF{reply: reply}
	f.Server = httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := r.Method + " " + r.URL.Path
		if r.Method == http.MethodDelete {
			b, _ := io.ReadAll(r.Body)
			call += string(b)
		}
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		f.reply(w, r)
	}), &http2.Server{}))
	t.Cleanup(func() { f.CloseClientConnections(); f.Close() })
	return f
}

func (f *fakeNRF) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func testRegistrar(nrf string) *NRFRegistrar {
	return NewNRFRegistrar("ausf", nrf, "id-1", NFProfile{NFInstanceID: "id-1", NFType: "AUSF"}, zap.NewNop(),
		peertracker.New(), mustClient(config.SBIClientConfig{Mode: RoutingModeDirect, ReconnectHoldoffTime: time.Hour}))
}

const nfPath = "/nnrf-nfm/v1/nf-instances/id-1"

func TestDeregister(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotFound} {
		nrf := newFakeNRF(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(status)
				return
			}
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"heartBeatTimer":1}`)
		})
		var g Registration
		r := testRegistrar(nrf.URL)
		if !g.Start(r) {
			t.Fatal("not registered")
		}
		g.Deregister(context.Background())
		// One DELETE without a body, and nothing after it: a heartbeat would get
		// a 404 and register the NF again.
		time.Sleep(1200 * time.Millisecond)
		if got := nrf.seen(); !slices.Equal(got, []string{"PUT " + nfPath, "DELETE " + nfPath}) {
			t.Errorf("status %d: %q", status, got)
		}
		if err := r.Register(); err == nil || len(nrf.seen()) != 2 {
			t.Error("registered again after the deregistration")
		}
		if len(r.peers.List()) != 0 {
			t.Error("the NRF is still a peer")
		}
	}
}

func TestDeregisterWithoutRegistration(t *testing.T) {
	nrf := newFakeNRF(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	var g Registration
	g.Deregister(context.Background())
	if g.Start(testRegistrar(nrf.URL)) || len(nrf.seen()) != 0 {
		t.Errorf("registered after the deregistration: %q", nrf.seen())
	}
}

// An NRF that refuses, or does not answer: the shutdown goes on, and so does
// not the registration.
func TestDeregisterWithNRFTrouble(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request){
		"refuses": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"hangs": func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-hang:
			case <-r.Context().Done():
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			nrf := newFakeNRF(t, reply)
			var g Registration
			started := make(chan bool, 1)
			go func() { started <- g.Start(testRegistrar(nrf.URL)) }()
			for len(nrf.seen()) == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			begin := time.Now()
			g.Deregister(ctx)
			if d := time.Since(begin); d > time.Second {
				t.Errorf("deregistration took %v", d)
			}
			select {
			case ok := <-started:
				if ok {
					t.Error("registered")
				}
			case <-time.After(time.Second):
				t.Error("still trying to register")
			}
		})
	}
}

func TestHeartbeatIntervalFromNRF(t *testing.T) {
	var body string
	status := http.StatusCreated
	nrf := newFakeNRF(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	r := testRegistrar(nrf.URL)
	check := func(want time.Duration) {
		t.Helper()
		if got := r.heartbeatInterval(); got != want {
			t.Errorf("answer %q: interval %v, want %v", body, got, want)
		}
	}
	check(60 * time.Second)
	for _, c := range []struct {
		body string
		want time.Duration
	}{
		{`{"nfInstanceId":"id-1","heartBeatTimer":10}`, 10 * time.Second},
		{``, 10 * time.Second},
		{`{"heartBeatTimer":0}`, 10 * time.Second},
		{`{"heartBeatTimer":-5}`, 10 * time.Second},
		{`{"heartBeatTimer":"x"}`, 10 * time.Second},
		{`{"heartBeatTimer":90}`, 90 * time.Second},
	} {
		body = c.body
		if err := r.Register(); err != nil {
			t.Fatal(err)
		}
		check(c.want)
	}
	status, body = http.StatusOK, `{"heartBeatTimer":20}`
	r.heartbeatOnce(context.Background(), nrf.URL+nfPath, nil)
	check(20 * time.Second)
}

func TestHeartbeatIsSentAtTheIntervalOfTheNRF(t *testing.T) {
	beat := make(chan struct{}, 9)
	nrf := newFakeNRF(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			beat <- struct{}{}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"heartBeatTimer":1}`)
	})
	r := testRegistrar(nrf.URL)
	r.Start()
	defer r.Deregister(context.Background())
	for i := 0; i < 2; i++ {
		select {
		case <-beat:
		case <-time.After(3 * time.Second):
			t.Fatal("no heartbeat after 3 s, the NRF asked for one each second")
		}
	}
}
