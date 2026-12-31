package sbi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// udmProfile is an NFProfile; extra are members of the profile, svc of the
// service.
func udmProfile(id, extra, svc string) string {
	return `{"nfInstanceId":"` + id + `","nfType":"UDM","nfStatus":"REGISTERED","ipv4Addresses":["192.0.2.99"]` + extra +
		`,"nfServices":[{"serviceInstanceId":"s","serviceName":"nudm-ueau","versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}],` +
		`"scheme":"http","nfServiceStatus":"REGISTERED"` + svc + `}]}`
}

func newTestDiscovery(nrf string, mode config.SBIClientConfig) *Discovery {
	return NewDiscovery(mustClient(mode), nrf+"/", "AUSF", "ausf-1", "UDM", "nudm-ueau")
}

func TestDiscoveryKeepsTheResult(t *testing.T) {
	var asked atomic.Int32
	var answer atomic.Value
	answer.Store(`{"validityPeriod":60,"nfInstances":[` + udmProfile("u1", "", "") + `]}`)
	nrf := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if want := "/nnrf-disc/v1/nf-instances?requester-nf-instance-id=ausf-1&requester-nf-type=AUSF&service-names=nudm-ueau&target-nf-type=UDM"; r.Method != "GET" ||
			r.URL.String() != want && r.URL.String() != strings.Replace(want, "&target", "&supi=imsi-001010000000001&target", 1) {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		io.WriteString(w, answer.Load().(string))
	})
	d := newTestDiscovery(nrf.URL, config.SBIClientConfig{})
	now := time.Now()
	d.now = func() time.Time { return now }
	all := func(want int32) {
		t.Helper()
		got, err := d.All(context.Background())
		if err != nil || len(got) != 1 || got[0].APIRoot != "http://192.0.2.99" || got[0].NFInstanceID != "u1" {
			t.Fatalf("%+v %v", got, err)
		}
		if n := asked.Load(); n != want {
			t.Errorf("asked %d times, want %d", n, want)
		}
	}
	all(1)
	now = now.Add(59 * time.Second)
	all(1)
	now = now.Add(time.Second)
	all(2)
	d.Failed("http://192.0.2.99")
	all(3)
	all(3)
	if got, err := d.ForSUPI(context.Background(), "imsi-001010000000001"); len(got) != 1 || err != nil {
		t.Error(got, err)
	}

	// An empty result is not kept.
	now = now.Add(time.Hour)
	answer.Store(`{"validityPeriod":3600,"nfInstances":[]}`)
	if got, err := d.All(context.Background()); len(got) != 0 || err != nil {
		t.Error(got, err)
	}
	answer.Store(`{"validityPeriod":3600,"nfInstances":[{"nfInstanceId":7},` + udmProfile("u1", "", "") + `]}`)
	all(6)

	// Requests at the same time ask once.
	now = now.Add(2 * time.Hour)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() { defer wg.Done(); d.All(context.Background()) }()
	}
	wg.Wait()
	all(7)
}

func TestDiscoveryErrors(t *testing.T) {
	for name, c := range map[string]struct {
		status   int
		body     string
		noAnswer bool
	}{
		"forbidden":   {403, "", false},
		"unavailable": {503, "", true},
		"not JSON":    {200, "x", false},
	} {
		nrf := h2cServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(c.status); io.WriteString(w, c.body) })
		if _, err := newTestDiscovery(nrf.URL, config.SBIClientConfig{}).All(context.Background()); err == nil || errors.Is(err, ErrNoAnswer) != c.noAnswer {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newTestDiscovery("http://127.0.0.1:1", config.SBIClientConfig{}).All(context.Background()); !errors.Is(err, ErrNoAnswer) {
		t.Error(err)
	}
}

// TS 29.510 table 6.2.6.2.4-1.
func TestDiscoveredAddress(t *testing.T) {
	const ep = `,"ipEndPoints":[{"ipv4Address":"192.0.2.1","port":7777}]`
	for name, c := range map[string]struct {
		profile, service string
		direct, scp      string
	}{
		"end point":              {"", ep, "http://192.0.2.1:7777", "http://192.0.2.1:7777"},
		"address of the profile": {"", "", "http://192.0.2.99", "http://192.0.2.99"},
		"port without address":   {"", `,"ipEndPoints":[{"port":81}]`, "http://192.0.2.99:81", "http://192.0.2.99:81"},
		"IPv6":                   {"", `,"ipEndPoints":[{"ipv6Address":"2001:db8::1"}]`, "http://[2001:db8::1]", "http://[2001:db8::1]"},
		"prefix":                 {"", ep + `,"apiPrefix":"/a/b/"`, "http://192.0.2.1:7777/a/b", "http://192.0.2.1:7777/a/b"},
		"FQDN of the service":    {`,"fqdn":"p.example.org"`, ep + `,"fqdn":"s.example.org"`, "http://192.0.2.1:7777", "http://s.example.org:7777"},
		"FQDN of the profile":    {`,"fqdn":"p.example.org"`, ep, "http://192.0.2.1:7777", "http://p.example.org:7777"},
		"TLS with FQDN":          {`,"fqdn":"p.example.org"`, ep + `,"scheme":"https"`, "https://p.example.org:7777", "https://p.example.org:7777"},
		"TLS, default port":      {`,"fqdn":"p.example.org"`, `,"scheme":"https"`, "https://p.example.org", "https://p.example.org"},
		"suspended":              {"", ep + `,"nfServiceStatus":"SUSPENDED"`, "", ""},
		"NF suspended":           {`,"nfStatus":"SUSPENDED"`, ep, "", ""},
		"other NF type":          {`,"nfType":"UDR"`, ep, "", ""},
		"other service":          {"", ep + `,"serviceName":"nudm-sdm"`, "", ""},
		"only v2":                {"", ep + `,"versions":[{"apiVersionInUri":"v2"}]`, "", ""},
		"bad scheme":             {"", ep + `,"scheme":"file"`, "", ""},
		"bad address":            {"", `,"ipEndPoints":[{"ipv4Address":"192.0.2.1/x?"}]`, "", ""},
		"bad FQDN":               {`,"fqdn":"u@p.example.org/x"`, `,"scheme":"https"`, "", ""},
		"bad prefix":             {"", ep + `,"apiPrefix":"@192.0.2.7"`, "", ""},
		"prefix with a query":    {"", ep + `,"apiPrefix":"/a?b"`, "", ""},
	} {
		var p discoveredProfile
		if err := json.Unmarshal([]byte(udmProfile("u", c.profile, c.service)), &p); err != nil {
			t.Fatal(name, err)
		}
		for scp, want := range map[bool]string{false: c.direct, true: c.scp} {
			got := ""
			if ts := p.targets("UDM", "nudm-ueau", scp); len(ts) == 1 {
				got = ts[0].APIRoot
			}
			if got != want {
				t.Errorf("%s, SCP %v: %q, want %q", name, scp, got, want)
			}
		}
	}

	// nfServiceList, and the values of the service before those of the profile.
	var p discoveredProfile
	raw := strings.Replace(udmProfile("u", `,"priority":1,"capacity":2`, ep+`,"priority":3`), `"nfServices":[`, `"nfServiceList":{"s":`, 1)
	if err := json.Unmarshal([]byte(strings.TrimSuffix(raw, "]}")+"}}"), &p); err != nil {
		t.Fatal(err)
	}
	if ts := p.targets("UDM", "nudm-ueau", false); len(ts) != 1 || ts[0].Priority != 3 || ts[0].Capacity != 2 {
		t.Errorf("%+v", ts)
	}
}

// RFC 2782: the lowest priority first, and the weight as the probability.
func TestOrder(t *testing.T) {
	d := newTestDiscovery("http://nrf.example.org", config.SBIClientConfig{})
	targets := []Target{
		{APIRoot: "last", Priority: 9, Capacity: 65535},
		{APIRoot: "one", Priority: 1, Capacity: 10},
		{APIRoot: "three", Priority: 1, Capacity: 30},
		{APIRoot: "one", Priority: 9, Capacity: 1}, // another service instance at the same address
	}
	const runs = 20000
	first := map[string]int{}
	for range runs {
		got := d.Order(targets)
		if len(got) != 3 || got[2] != "last" {
			t.Fatal(got)
		}
		first[got[0]]++
	}
	// Of the 41 numbers from 0 to 40, 0 is for the first of the list.
	if share := float64(first["three"]) / runs; share < 0.72 || share > 0.78 {
		t.Errorf("weight 30 of 40 is first in %.3f of the cases", share)
	}
	// All weights 0: each of them comes first at times.
	first = map[string]int{}
	for range 1000 {
		first[d.Order([]Target{{APIRoot: "a"}, {APIRoot: "b"}})[0]]++
	}
	if first["a"] < 350 || first["b"] < 350 {
		t.Errorf("without weights: %v", first)
	}

	now := time.Now()
	d.now = func() time.Time { return now }
	d.Failed("one")
	d.Failed("three")
	if got := d.Order(targets); got[0] != "last" || len(got) != 3 {
		t.Errorf("failed ones first: %v", got)
	}
	now = now.Add(failedFor)
	if got := d.Order(targets); got[2] != "last" {
		t.Errorf("still last after %v: %v", failedFor, got)
	}
}

// TS 29.510 tables 6.1.6.2.7-1 and 6.1.6.2.9-1, with their examples.
func TestUDMInfo(t *testing.T) {
	for name, c := range map[string]struct {
		info         string
		ri           string
		servesRI     bool
		supi         string
		serves, know bool
	}{
		"no udmInfo":         {``, "678", true, "imsi-123456789040000", true, true},
		"empty udmInfo":      {`,"udmInfo":{}`, "678", true, "imsi-123456789040000", true, true},
		"indicator":          {`,"udmInfo":{"routingIndicators":["678"]}`, "678", true, "imsi-1", true, true},
		"other indicator":    {`,"udmInfo":{"routingIndicators":["678"]}`, "0678", false, "imsi-1", true, true},
		"default indicator":  {`,"udmInfo":{"routingIndicators":["678"]}`, "0", true, "imsi-1", true, true},
		"range":              {`,"udmInfo":{"supiRanges":[{"start":"123456789040000","end":"123456789059999"}]}`, "1", true, "imsi-123456789059999", true, true},
		"outside":            {`,"udmInfo":{"supiRanges":[{"start":"123456789040000","end":"123456789059999"}]}`, "1", true, "imsi-123456789060000", false, true},
		"pattern":            {`,"udmInfo":{"supiRanges":[{"pattern":"^imsi-12345678904[0-9]{4}$"}]}`, "1", true, "imsi-123456789049999", true, true},
		"pattern, no match":  {`,"udmInfo":{"supiRanges":[{"pattern":"imsi-1"}]}`, "1", true, "imsi-12", false, true},
		"pattern not for Go": {`,"udmInfo":{"supiRanges":[{"pattern":"(?=x)"}]}`, "1", true, "imsi-12", false, false},
		"group":              {`,"udmInfo":{"groupId":"g"}`, "1", true, "imsi-12", false, false},
		"list":               {`,"udmInfoList":{"a":{"routingIndicators":["1"],"supiRanges":[{"start":"11","end":"12"}]},"b":{"routingIndicators":["2"],"supiRanges":[{"start":"21","end":"22"}]}}`, "2", true, "imsi-12", true, true},
	} {
		var p discoveredProfile
		if err := json.Unmarshal([]byte(udmProfile("u", c.info, "")), &p); err != nil {
			t.Fatal(name, err)
		}
		ts := p.targets("UDM", "nudm-ueau", false)
		if got := ts[0].ServesRoutingIndicator(c.ri); got != c.servesRI {
			t.Errorf("%s: routing indicator %v", name, got)
		}
		if serves, known := ts[0].ServesSUPI(c.supi); serves != c.serves || known != c.know {
			t.Errorf("%s: SUPI %v, known %v", name, serves, known)
		}
	}
}

// TS 29.500 §5.2.3.2.4: the apiRoot has the prefix, so the path has not.
func TestSCPRequestWithPrefix(t *testing.T) {
	c := mustClient(config.SBIClientConfig{Mode: RoutingModeSCP, SCPAddress: "http://scp.example.org:7777/s"})
	for root, want := range map[string][2]string{
		"http://udm.example.org:7777/a/b": {"http://udm.example.org:7777/a/b", "http://scp.example.org:7777/s/nudm-ueau/v1/x"},
		"http://udm.example.org:7777":     {"http://udm.example.org:7777", "http://scp.example.org:7777/s/nudm-ueau/v1/x"},
	} {
		req, err := c.NewRequestWithOptions(context.Background(), "GET", root+"/nudm-ueau/v1/x", nil, RequestOptions{TargetAPIRoot: root})
		if err != nil {
			t.Fatal(err)
		}
		if got := [2]string{req.Header.Get("3gpp-Sbi-Target-apiRoot"), req.URL.String()}; !slices.Equal(got[:], want[:]) {
			t.Errorf("%v, want %v", got, want)
		}
	}
	if _, err := c.NewRequestWithOptions(context.Background(), "GET", "http://a.example.org/x", nil, RequestOptions{TargetAPIRoot: "http://b.example.org"}); err == nil {
		t.Error("another host than the API root")
	}
}

// After a failed instance the result is used without the NRF until it expires,
// and no longer.
func TestDiscoveryWithoutNRFUntilItExpires(t *testing.T) {
	down := false
	srv := h2cServer(t, func(w http.ResponseWriter, _ *http.Request) {
		if down {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		io.WriteString(w, `{"validityPeriod":60,"nfInstances":[`+udmProfile("u", "", `,"ipEndPoints":[{"ipv4Address":"192.0.2.1"}]`)+`]}`)
	})
	d := newTestDiscovery(srv.URL, config.SBIClientConfig{})
	now := time.Now()
	d.now = func() time.Time { return now }
	if ts, err := d.All(context.Background()); err != nil || len(ts) != 1 {
		t.Fatalf("%v %v", ts, err)
	}
	down = true
	d.Failed("http://192.0.2.1")
	now = now.Add(59 * time.Second)
	if ts, err := d.All(context.Background()); err != nil || len(ts) != 1 {
		t.Errorf("still valid: %v %v", ts, err)
	}
	now = now.Add(2 * time.Second)
	if _, err := d.All(context.Background()); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("expired: %v", err)
	}
}
