package ausf

import (
	"io"
	"net/http"
	"testing"

	"go.uber.org/zap"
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
