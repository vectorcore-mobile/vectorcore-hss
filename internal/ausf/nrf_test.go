package ausf

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

func TestNRFRegistration(t *testing.T) {
	got := make(chan string, 4)
	nrf := newH2CServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- r.Method + " " + r.URL.Path + " " + string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	cfg := testConfig()
	cfg.NRFAddress = nrf.URL
	s, err := New(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s.StartNRFRegistration()

	const id = "11111111-1111-4111-8111-111111111111"
	want := `PUT /nnrf-nfm/v1/nf-instances/` + id + ` {"nfInstanceId":"` + id + `","nfInstanceName":"vectorcore-ausf","nfType":"AUSF","nfStatus":"REGISTERED",` +
		`"heartBeatTimer":60,"plmnList":[{"mcc":"001","mnc":"01"}],"ipv4Addresses":["192.0.2.10"],"allowedNfTypes":["AMF"],` +
		`"nfServices":[{"serviceInstanceId":"nausf-auth","serviceName":"nausf-auth","versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.2.3"}],` +
		`"scheme":"http","nfServiceStatus":"REGISTERED","ipEndPoints":[{"ipv4Address":"192.0.2.10","port":7777}]}]}`
	if g := <-got; g != want {
		t.Errorf("registration\n got %s\nwant %s", g, want)
	}
	if peers := s.pt.List(); len(peers) != 1 || peers[0].Name != "NRF" {
		t.Errorf("peers %+v", peers)
	}
}

// priority and capacity are sent only if set; 0 is a value (the most preferred).
func TestNRFPriorityAndCapacity(t *testing.T) {
	zero, max := 0, 65535
	for _, c := range []struct {
		sel  config.NFSelection
		want string
	}{
		{config.NFSelection{}, `"heartBeatTimer":60,"plmnList"`},
		{config.NFSelection{Priority: &zero}, `"heartBeatTimer":60,"priority":0,"plmnList"`},
		{config.NFSelection{Priority: &max, Capacity: &zero}, `"heartBeatTimer":60,"priority":65535,"capacity":0,"plmnList"`},
	} {
		cfg := testConfig()
		cfg.NFSelection = c.sel
		s, err := New(cfg, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(s.nfProfile())
		if err != nil || !strings.Contains(string(b), c.want) {
			t.Errorf("%s does not have %s (%v)", b, c.want, err)
		}
	}
}
