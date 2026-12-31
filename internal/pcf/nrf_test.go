package pcf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

func TestNRFProfileFQDN(t *testing.T) {
	got := make(chan sbi.NFProfile, 1)
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			return // deregistration
		}
		var p sbi.NFProfile
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusCreated)
		got <- p
	}))
	nrf.Config.Protocols = new(http.Protocols)
	nrf.Config.Protocols.SetUnencryptedHTTP2(true)
	nrf.Start()
	defer nrf.Close()
	for cert, want := range map[string]string{"c": "hss.example.org", "": ""} {
		s := New(config.PCFConfig{FQDN: "hss.example.org", TLSCertFile: cert, AdvertiseAddress: "192.0.2.10", BindPort: 7777, NRFAddress: nrf.URL}, nil, zap.NewNop())
		go s.StartNRFRegistration()
		select {
		case p := <-got:
			if p.FQDN != want || p.IPv4Addresses[0] != "192.0.2.10" || len(p.NFServices) != 3 {
				t.Errorf("TLS %q: %+v", cert, p)
			}
			for _, svc := range p.NFServices {
				if svc.FQDN != want {
					t.Errorf("TLS %q, %s: %q, want %q", cert, svc.ServiceName, svc.FQDN, want)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no registration")
		}
		s.Deregister(t.Context())
	}
}
