package sbi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
)

func TestNRFHeartbeatRemovesPeerOnRequestBuildError(t *testing.T) {
	peers := peertracker.New()
	r := NewNRFRegistrar("udm", "http://127.0.0.1:7777", "inst-1", NFProfile{
		NFInstanceID: "inst-1",
		NFType:       "UDM",
	}, zap.NewNop(), peers, mustClient(config.SBIClientConfig{Mode: RoutingModeSCP}))
	r.addPeer("NRF", r.nrfAddress)

	r.heartbeatOnce(context.Background(), "http://127.0.0.1:7777/nnrf-nfm/v1/nf-instances/inst-1", []byte(`[]`))

	if got := peers.List(); len(got) != 0 {
		t.Fatalf("expected heartbeat build failure to remove NRF peer, got %#v", got)
	}
}

func TestNRFHeartbeatRemovesPeerOnTransportError(t *testing.T) {
	peers := peertracker.New()
	r := NewNRFRegistrar("udm", "http://127.0.0.1:1", "inst-1", NFProfile{
		NFInstanceID: "inst-1",
		NFType:       "UDM",
	}, zap.NewNop(), peers, mustClient(config.SBIClientConfig{Mode: RoutingModeDirect}))
	r.addPeer("NRF", r.nrfAddress)

	r.heartbeatOnce(context.Background(), "http://127.0.0.1:1/nnrf-nfm/v1/nf-instances/inst-1", []byte(`[]`))

	if got := peers.List(); len(got) != 0 {
		t.Fatalf("expected transport failure to remove NRF peer, got %#v", got)
	}
}

func TestNRFHeartbeatAddsPeerOnSuccess(t *testing.T) {
	srv := httptest.NewUnstartedServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPatch {
			t.Fatalf("unexpected method %s", req.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	srv.Start()
	defer srv.Close()

	peers := peertracker.New()
	r := NewNRFRegistrar("udm", srv.URL, "inst-1", NFProfile{
		NFInstanceID: "inst-1",
		NFType:       "UDM",
	}, zap.NewNop(), peers, mustClient(config.SBIClientConfig{Mode: RoutingModeDirect}))

	r.heartbeatOnce(context.Background(), srv.URL+"/nnrf-nfm/v1/nf-instances/inst-1", []byte(`[]`))

	got := peers.List()
	if len(got) != 1 {
		t.Fatalf("expected successful heartbeat to add NRF peer, got %#v", got)
	}
	if got[0].Name != "NRF" {
		t.Fatalf("expected peer name NRF, got %#v", got[0])
	}
}

func TestNRFHeartbeatReregistersOnNotFound(t *testing.T) {
	var patchCalls atomic.Int32
	var putCalls atomic.Int32
	srv := httptest.NewUnstartedServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPatch:
			patchCalls.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case http.MethodPut:
			putCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
		default:
			t.Fatalf("unexpected method %s", req.Method)
		}
	}), &http2.Server{}))
	srv.Start()
	defer srv.Close()

	peers := peertracker.New()
	r := NewNRFRegistrar("udm", srv.URL, "inst-1", NFProfile{
		NFInstanceID: "inst-1",
		NFType:       "UDM",
	}, zap.NewNop(), peers, mustClient(config.SBIClientConfig{Mode: RoutingModeDirect}))

	r.heartbeatOnce(context.Background(), srv.URL+"/nnrf-nfm/v1/nf-instances/inst-1", []byte(`[]`))

	if got := patchCalls.Load(); got != 1 {
		t.Fatalf("expected 1 PATCH call, got %d", got)
	}
	if got := putCalls.Load(); got != 1 {
		t.Fatalf("expected 1 PUT re-registration call, got %d", got)
	}
	got := peers.List()
	if len(got) != 1 {
		t.Fatalf("expected successful re-registration to add NRF peer, got %#v", got)
	}
	if got[0].Name != "NRF" {
		t.Fatalf("expected peer name NRF, got %#v", got[0])
	}
}

// TS 29.501 §4.4.1, §4.3.1.1: no apiPrefix, as we have no path in front of the
// API name; apiFullVersion is MAJOR.MINOR.PATCH.
func TestMakeService(t *testing.T) {
	raw, err := json.Marshal(MakeService("nudm-sdm", "http", "192.0.2.1", 7777, []string{"v1", "v2"}))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"serviceInstanceId":"nudm-sdm","serviceName":"nudm-sdm",` +
		`"versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"},{"apiVersionInUri":"v2","apiFullVersion":"2.0.0"}],` +
		`"scheme":"http","nfServiceStatus":"REGISTERED","ipEndPoints":[{"ipv4Address":"192.0.2.1","port":7777}],` +
		`"allowedNfTypes":["AMF","SMF","SMSF","GMLC","NEF","5G_DDNMF","NWDAF","DCCF","AF","HSS","PKMF","PANF","TSCTSF"]}`
	if string(raw) != want {
		t.Errorf("got  %s\nwant %s", raw, want)
	}
}

// Priority and capacity are in the profile and in each service, or in neither.
func TestServicePriorityAndCapacity(t *testing.T) {
	zero, some := 0, 7
	for _, tc := range []struct{ priority, capacity *int }{{nil, nil}, {&zero, nil}, {&some, &zero}} {
		in := []NFService{{ServiceName: "a"}, {ServiceName: "b"}}
		r := NewNRFRegistrar("x", "", "i", NFProfile{Priority: tc.priority, Capacity: tc.capacity, NFServices: in}, zap.NewNop(), nil, mustClient(config.SBIClientConfig{}))
		raw, _ := json.Marshal(r.profile)
		var got struct {
			NFServices []map[string]any `json:"nfServices"`
		}
		if err := json.Unmarshal(raw, &got); err != nil || len(got.NFServices) != 2 {
			t.Fatalf("%s %v", raw, err)
		}
		for _, s := range got.NFServices {
			for name, want := range map[string]*int{"priority": tc.priority, "capacity": tc.capacity} {
				v, there := s[name]
				if there != (want != nil) || there && v != float64(*want) {
					t.Errorf("%s of %v: %v", name, s["serviceName"], v)
				}
			}
		}
		if in[0].Priority != nil {
			t.Error("the caller's services are changed")
		}
	}
}
