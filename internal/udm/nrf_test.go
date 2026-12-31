package udm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// The UDM and the UDR each have a profile, and both are removed at the end.
func TestNRFProfiles(t *testing.T) {
	var mu sync.Mutex
	profiles := map[string]sbi.NFProfile{}
	put := make(chan struct{}, 10)
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		id := strings.TrimPrefix(r.URL.Path, "/nnrf-nfm/v1/nf-instances/")
		switch r.Method {
		case "PUT":
			var p sbi.NFProfile
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil || p.NFInstanceID != id {
				t.Errorf("PUT %s: %v %+v", id, err, p)
			}
			profiles[p.NFType] = p
			w.WriteHeader(http.StatusCreated)
			put <- struct{}{}
		case "DELETE":
			for typ, p := range profiles {
				if p.NFInstanceID == id {
					delete(profiles, typ)
				}
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Config.Protocols.SetHTTP1(true)
	nrf.Start()
	defer nrf.Close()

	s, _ := newTestUDMServer(t)
	s.cfg.NRFAddress = nrf.URL
	s.StartNRFRegistration()
	for range 2 {
		select {
		case <-put:
		case <-time.After(5 * time.Second):
			t.Fatal("no registration")
		}
	}
	mu.Lock()
	udm, udr := profiles["UDM"], profiles["UDR"]
	mu.Unlock()
	names := func(p sbi.NFProfile) (n []string) {
		for _, svc := range p.NFServices {
			n = append(n, svc.ServiceName)
		}
		return n
	}
	if got := names(udm); !reflect.DeepEqual(got, []string{"nudm-ueau", "nudm-sdm", "nudm-uecm"}) || udm.UDRInfo != nil {
		t.Errorf("UDM: %v %+v", got, udm.UDRInfo)
	}
	for _, svc := range udm.NFServices {
		want := []string(nil) // the list of the profile applies
		if svc.ServiceName == "nudm-ueau" {
			want = []string{"AUSF"}
		}
		if !reflect.DeepEqual(svc.AllowedNFTypes, want) {
			t.Errorf("%s: allowedNfTypes %v, want %v", svc.ServiceName, svc.AllowedNFTypes, want)
		}
	}
	if got := names(udr); !reflect.DeepEqual(got, []string{"nudr-dr"}) || udr.UDRInfo == nil ||
		!reflect.DeepEqual(udr.UDRInfo.SupportedDataSets, []string{"POLICY", "P_UE"}) {
		t.Errorf("UDR: %v %+v", got, udr.UDRInfo)
	}
	if udm.NFInstanceID == "" || udr.NFInstanceID == "" || udm.NFInstanceID == udr.NFInstanceID {
		t.Errorf("instance IDs %q, %q", udm.NFInstanceID, udr.NFInstanceID)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.Deregister(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(profiles) != 0 {
		t.Errorf("left at the NRF: %v", profiles)
	}
}

func TestNRFProfileFQDNAndInstanceIDs(t *testing.T) {
	s, _ := newTestUDMServer(t)
	s.cfg.FQDN = "hss.example.org"
	if u, r := s.udmProfile("http", "192.0.2.1"), s.udrProfile("http", "192.0.2.1"); u.FQDN != "" || r.FQDN != "" {
		t.Errorf("without TLS: %q %q", u.FQDN, r.FQDN)
	}
	s.cfg.TLSCertFile = "c"
	if u, r := s.udmProfile("https", "192.0.2.1"), s.udrProfile("https", "192.0.2.1"); u.FQDN != "hss.example.org" || r.FQDN != "hss.example.org" {
		t.Errorf("with TLS: %q %q", u.FQDN, r.FQDN)
	}

	const id = "22222222-2222-4222-8222-222222222222"
	cfg := s.cfg
	cfg.UDRNFInstanceID = id
	if got := New(cfg, nil, s.log).udrProfile("http", "192.0.2.1").NFInstanceID; got != id {
		t.Errorf("UDR instance ID %q", got)
	}
	cfg.UDRNFInstanceID = ""
	if a, b := New(cfg, nil, s.log).udrInstanceID, New(cfg, nil, s.log).udrInstanceID; a == b || !sbi.IsUUIDv4(a) {
		t.Errorf("generated UDR instance IDs %q, %q", a, b)
	}
}
