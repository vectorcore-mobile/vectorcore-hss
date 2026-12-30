package fivegc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/pcf"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
	"github.com/svinson1121/vectorcore-hss/internal/udm"
)

type fakeNF struct{ pt, fpt *peertracker.Tracker }

func (f *fakeNF) MountRoutes(r *chi.Mux) {
	r.Get("/fake", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
}
func (f *fakeNF) StartNRFRegistration()                        {}
func (f *fakeNF) Deregister(context.Context)                   {}
func (f *fakeNF) UsePeerTrackers(pt, fpt *peertracker.Tracker) { f.pt, f.fpt = pt, fpt }

func get(r http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// Every combination of the three NFs, on the address of 5gc.sbi: exactly one
// listener opens that port.
func TestUseSharedCombinations(t *testing.T) {
	for i := 0; i < 8; i++ {
		udmOn, pcfOn, ausfOn := i&1 != 0, i&2 != 0, i&4 != 0
		u := config.UDMConfig{Enabled: udmOn, BindAddress: "::", BindPort: 7777}
		p := config.PCFConfig{Enabled: pcfOn, BindAddress: "::", BindPort: 7777}
		a := config.AUSFConfig{BindAddress: "::", BindPort: 7777}
		a.Enabled = ausfOn

		shared := UseShared(u, p, a)
		if want := ausfOn || udmOn && pcfOn; shared != want {
			t.Errorf("udm %v pcf %v ausf %v: shared %v, want %v", udmOn, pcfOn, ausfOn, shared, want)
		}
		listeners := 0
		if shared {
			listeners = 1
		} else {
			if udmOn {
				listeners++
			}
			if pcfOn {
				listeners++
			}
		}
		if any := udmOn || pcfOn || ausfOn; any && listeners != 1 || !any && listeners != 0 {
			t.Errorf("udm %v pcf %v ausf %v: %d listeners on one port", udmOn, pcfOn, ausfOn, listeners)
		}
	}
	// The older separate blocks have separate ports.
	if UseShared(config.UDMConfig{Enabled: true, BindPort: 7777}, config.PCFConfig{Enabled: true, BindPort: 7778}, config.AUSFConfig{}) {
		t.Error("UDM and PCF on different ports must not be shared")
	}
}

func TestRouterMountsEveryNF(t *testing.T) {
	log := zap.NewNop()
	u := udm.New(config.UDMConfig{}, nil, log)
	p := pcf.New(config.PCFConfig{}, nil, log)
	f := &fakeNF{}

	for name, c := range map[string]struct {
		nfs    []NF
		health string
	}{
		"udm+pcf":     {[]NF{u, p}, `{"status":"ok","nf":"PCF"}`},
		"udm+other":   {[]NF{u, f}, `{"status":"ok","nf":"UDM/UDR"}`},
		"other only":  {[]NF{f}, `{"status":"ok"}`},
		"all of them": {[]NF{u, p, f}, `{"status":"ok","nf":"PCF"}`},
	} {
		t.Run(name, func(t *testing.T) {
			s := New(Listener{}, log, c.nfs...)
			r := s.router()
			if rec := get(r, "/health"); rec.Code != http.StatusOK || rec.Body.String() != c.health {
				t.Errorf("/health: %d %s, want %s", rec.Code, rec.Body, c.health)
			}
			for path, want := range map[string]string{ // TS 29.500 table 5.2.7.2-1
				"/nudm-uecm/v9/imsi-001010000000001/registrations": `400 "cause":"INVALID_API"`,
				"/nsmf-pdusession/v1/sm-contexts":                  `400 "cause":"INVALID_API"`,
				"/nudm-uecm/v1/imsi-001010000000001/x":             `404 "cause":"RESOURCE_URI_STRUCTURE_NOT_FOUND"`,
				"/npcf-smpolicycontrol/v1/x":                       `404 "title":"Not Found"`,
			} {
				if len(c.nfs) == 1 || c.nfs[1] == NF(f) {
					break // not both the UDM and the PCF
				}
				rec := get(r, path)
				if status, member, _ := strings.Cut(want, " "); strconv.Itoa(rec.Code) != status || !strings.Contains(rec.Body.String(), member) ||
					rec.Header().Get("Content-Type") != "application/problem+json" {
					t.Errorf("%s: %d %s, want %s", path, rec.Code, rec.Body, want)
				}
			}
			for _, nf := range c.nfs {
				if nf == NF(f) {
					if rec := get(r, "/fake"); rec.Code != http.StatusNoContent {
						t.Errorf("/fake: %d", rec.Code)
					}
					if f.pt != s.Peers() || f.fpt != s.ForwardedPeers() {
						t.Error("peer trackers not shared")
					}
				}
			}
		})
	}
}
