package fivegc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/ausf"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/pcf"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
	"github.com/svinson1121/vectorcore-hss/internal/udm"
)

// What our four NFs register: each service has exactly its consumers
// (wantConsumers, as for the client certificates), and the NF the types of all
// its services. A service without a list would be open to all (TS 29.510 table
// 6.1.6.2.3-1 NOTE 5).
func TestRegisteredAllowedNFTypes(t *testing.T) {
	got := make(chan sbi.NFProfile, 4)
	nrf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			return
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

	log := zap.NewNop()
	var a config.AUSFConfig
	a.AdvertiseAddress, a.BindPort, a.NRFAddress, a.MCC, a.MNC = "192.0.2.10", 7777, nrf.URL, "001", "01"
	as, err := ausf.New(a, log)
	if err != nil {
		t.Fatal(err)
	}
	nfs := []NF{
		as,
		udm.New(config.UDMConfig{AdvertiseAddress: "192.0.2.10", BindPort: 7777, NRFAddress: nrf.URL}, nil, log),
		pcf.New(config.PCFConfig{AdvertiseAddress: "192.0.2.10", BindPort: 7777, NRFAddress: nrf.URL}, nil, log),
	}
	for _, nf := range nfs {
		go nf.StartNRFRegistration()
		defer nf.Deregister(t.Context())
	}

	sorted := func(s []string) string { s = slices.Clone(s); slices.Sort(s); return strings.Join(s, " ") }
	wantNF := map[string]string{ // by hand, not from the services
		"AUSF": "AMF UDM",
		"PCF":  "AF AMF NEF PCF PCSCF SMF TSCTSF",
		"UDM":  "5G_DDNMF AF AMF AUSF DCCF GMLC HSS NEF NSSAAF NWDAF PANF PKMF SMF SMSF SMS_GMSC TSCTSF",
		"UDR":  "NEF PCF UDM",
	}
	services := 0
	for range len(wantNF) {
		var p sbi.NFProfile
		select {
		case p = <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("no registration")
		}
		if have := sorted(p.AllowedNFTypes); have != wantNF[p.NFType] {
			t.Errorf("%s: %s, want %s", p.NFType, have, wantNF[p.NFType])
		}
		delete(wantNF, p.NFType)
		for _, svc := range p.NFServices {
			services++
			want := sorted(strings.Fields(wantConsumers[svc.ServiceName]))
			if have := sorted(svc.AllowedNFTypes); have != want || have == "" {
				t.Errorf("%s: %q, want %q", svc.ServiceName, have, want)
			}
		}
	}
	if services != len(wantConsumers) {
		t.Errorf("%d services registered, %d expected", services, len(wantConsumers))
	}
}
