package sbi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// discovery.go -- finding other NFs, as NF service consumer
// (Nnrf_NFDiscovery, TS 29.510 §5.3).

const (
	maxDiscoveryAnswer = 4 << 20
	// failedFor is how long an instance that did not answer is tried after the
	// others. It is our value; 3GPP defines none. The NRF finds out itself when
	// the heartbeats stop.
	failedFor = 30 * time.Second
)

// Target is a service instance that can be used.
type Target struct {
	NFInstanceID string
	APIRoot      string // with the apiPrefix, without a slash at the end
	Priority     int
	Capacity     int
	// UDMInfos are udmInfo and udmInfoList of the profile.
	UDMInfos []UDMInfo
}

// Discovery finds the instances of one service of one NF type and keeps the
// result.
type Discovery struct {
	client       *Client
	nrf          string
	nfType       string // ours
	instanceID   string
	targetNFType string
	service      string
	now          func() time.Time

	turn    ctxMutex // one request to the NRF at a time
	mu      sync.Mutex
	targets []Target
	expires time.Time
	recheck bool                 // an instance failed: ask the NRF before expires
	failed  map[string]time.Time // API root: tried last until then
}

func NewDiscovery(client *Client, nrfAddress, nfType, instanceID, targetNFType, service string) *Discovery {
	return &Discovery{
		client:       client,
		nrf:          strings.TrimRight(nrfAddress, "/"),
		nfType:       nfType,
		instanceID:   instanceID,
		targetNFType: targetNFType,
		service:      service,
		now:          time.Now,
		turn:         newCtxMutex(),
		failed:       make(map[string]time.Time),
	}
}

// All returns all instances. TS 29.510 §5.3.2.2.1: "The service consumer should
// reuse the previous result if [...] the validity period of the result is not
// expired."
func (d *Discovery) All(ctx context.Context) ([]Target, error) {
	if err := d.turn.lock(ctx); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	defer d.turn.unlock()
	d.mu.Lock()
	old, valid, recheck := d.targets, d.now().Before(d.expires), d.recheck
	d.mu.Unlock()
	if valid && !recheck {
		return old, nil
	}
	asked, reqCtx := d.now(), ctx
	if deadline, ok := ctx.Deadline(); ok && valid {
		// Leave time to use the old result.
		var cancel context.CancelFunc
		reqCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}
	targets, validity, err := d.request(reqCtx, nil)
	if err != nil && valid && ctx.Err() == nil {
		// The old result is still valid, and not asked for again.
		d.mu.Lock()
		d.recheck = false
		d.mu.Unlock()
		return old, nil
	}
	if err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		validity = 0 // do not wait for it when the first one comes
	}
	d.mu.Lock()
	d.targets, d.expires, d.recheck = targets, asked.Add(validity), false
	d.mu.Unlock()
	return targets, nil
}

// ForSUPI asks the NRF for the instances that serve the SUPI. The result is
// not kept.
func (d *Discovery) ForSUPI(ctx context.Context, supi string) ([]Target, error) {
	targets, _, err := d.request(ctx, url.Values{"supi": {supi}})
	return targets, err
}

// Failed is called for an instance that does not answer. The NRF is asked
// again the next time, and until it knows, the instance is tried last. If the
// NRF does not answer, the result is used until it expires.
func (d *Discovery) Failed(apiRoot string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	maps.DeleteFunc(d.failed, func(_ string, until time.Time) bool { return !now.Before(until) })
	d.failed[apiRoot] = now.Add(failedFor)
	d.recheck = true
}

// Order returns the API roots in the order to try them in. TS 29.510 table
// 6.2.6.2.4-1 NOTE 2: priority and capacity are used "in the same way that
// priority and weight are used for server selection as defined in IETF RFC
// 2782".
func (d *Discovery) Order(targets []Target) []string {
	left := slices.Clone(targets)
	var out []string
	for len(left) > 0 {
		next := pick(left)
		if !slices.Contains(out, left[next].APIRoot) {
			out = append(out, left[next].APIRoot)
		}
		left = slices.Delete(left, next, next+1)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	failed := func(root string) int {
		if now.Before(d.failed[root]) {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(out, func(a, b string) int { return failed(a) - failed(b) })
	return out
}

// pick is the algorithm of RFC 2782 ("Weight"): of the lowest priority, the
// first whose running sum of weights is at least a random number between 0 and
// the sum, with "all those with weight 0 [...] at the beginning of the list".
func pick(targets []Target) int {
	lowest := slices.MinFunc(targets, func(a, b Target) int { return cmp.Compare(a.Priority, b.Priority) }).Priority
	var list []int
	sum := 0
	for i, t := range targets {
		if t.Priority == lowest {
			list = append(list, i)
			sum += t.Capacity
		}
	}
	rand.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] }) // "in any order"
	slices.SortStableFunc(list, func(a, b int) int {
		return cmp.Compare(min(targets[a].Capacity, 1), min(targets[b].Capacity, 1))
	})
	n := rand.IntN(sum + 1)
	running := 0
	for _, i := range list {
		if running += targets[i].Capacity; running >= n {
			return i
		}
	}
	return list[len(list)-1]
}

// request is the Service Discovery Request of TS 29.510 §5.3.2.2.2.
func (d *Discovery) request(ctx context.Context, more url.Values) ([]Target, time.Duration, error) {
	query := url.Values{
		"target-nf-type":           {d.targetNFType},
		"requester-nf-type":        {d.nfType},
		"requester-nf-instance-id": {d.instanceID},
		"service-names":            {d.service},
	}
	maps.Copy(query, more)
	req, err := d.client.NewRequestWithOptions(ctx, http.MethodGet, d.nrf+"/nnrf-disc/v1/nf-instances?"+query.Encode(), nil, RequestOptions{
		RequesterNFType:       d.nfType,
		RequesterNFInstanceID: d.instanceID,
		TargetNFType:          "NRF",
		TargetServiceName:     "nnrf-disc",
	})
	if err != nil {
		return nil, 0, fmt.Errorf("discovery: %w", err)
	}
	req.Header.Set("Accept", "application/json, application/problem+json")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("discovery: %w from the NRF: %w", ErrNoAnswer, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryAnswer+1))
	if err != nil {
		return nil, 0, fmt.Errorf("discovery: %w from the NRF: %w", ErrNoAnswer, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return nil, 0, fmt.Errorf("discovery: %w from the NRF: status %d", ErrNoAnswer, resp.StatusCode)
	default:
		return nil, 0, fmt.Errorf("discovery: the NRF refused it: status %d", resp.StatusCode)
	}
	var result struct { // SearchResult, table 6.2.6.2.2-1
		ValidityPeriod int64             `json:"validityPeriod"`
		NFInstances    []json.RawMessage `json:"nfInstances"`
	}
	if len(raw) > maxDiscoveryAnswer || json.Unmarshal(raw, &result) != nil {
		return nil, 0, errors.New("discovery: the answer of the NRF is not SearchResult")
	}
	var targets []Target
	for _, one := range result.NFInstances {
		var p discoveredProfile
		if json.Unmarshal(one, &p) == nil { // a bad profile does not spoil the others
			targets = append(targets, p.targets(d.targetNFType, d.service, d.client.cfg.Mode == RoutingModeSCP)...)
		}
	}
	return targets, time.Duration(max(0, min(result.ValidityPeriod, math.MaxInt32))) * time.Second, nil
}

// discoveredProfile is the NFProfile of TS 29.510 table 6.2.6.2.3-1.
type discoveredProfile struct {
	NFInstanceID  string                       `json:"nfInstanceId"`
	NFType        string                       `json:"nfType"`
	NFStatus      string                       `json:"nfStatus"`
	FQDN          string                       `json:"fqdn"`
	IPv4Addresses []string                     `json:"ipv4Addresses"`
	IPv6Addresses []string                     `json:"ipv6Addresses"`
	Priority      *int                         `json:"priority"`
	Capacity      *int                         `json:"capacity"`
	UDMInfo       *UDMInfo                     `json:"udmInfo"`
	UDMInfoList   map[string]UDMInfo           `json:"udmInfoList"`
	NFServices    []discoveredService          `json:"nfServices"`
	NFServiceList map[string]discoveredService `json:"nfServiceList"`
}

// discoveredService is the NFService of table 6.2.6.2.4-1.
type discoveredService struct {
	ServiceName string `json:"serviceName"`
	Versions    []struct {
		APIVersionInURI string `json:"apiVersionInUri"`
	} `json:"versions"`
	Scheme          string `json:"scheme"`
	NFServiceStatus string `json:"nfServiceStatus"`
	FQDN            string `json:"fqdn"`
	IPEndPoints     []struct {
		IPv4Address string `json:"ipv4Address"`
		IPv6Address string `json:"ipv6Address"`
		Port        int    `json:"port"`
	} `json:"ipEndPoints"`
	APIPrefix string `json:"apiPrefix"`
	Priority  *int   `json:"priority"`
	Capacity  *int   `json:"capacity"`
}

func (p *discoveredProfile) targets(nfType, service string, scp bool) []Target {
	if p.NFType != nfType || p.NFStatus != "REGISTERED" {
		return nil
	}
	services := p.NFServices
	for _, s := range p.NFServiceList {
		services = append(services, s)
	}
	var infos []UDMInfo
	if p.UDMInfo != nil {
		infos = append(infos, *p.UDMInfo)
	}
	for _, info := range p.UDMInfoList {
		infos = append(infos, info)
	}
	var out []Target
	for _, s := range services {
		if s.ServiceName != service || s.NFServiceStatus != "REGISTERED" {
			continue
		}
		v1 := false
		for _, v := range s.Versions {
			v1 = v1 || v.APIVersionInURI == "v1"
		}
		root := p.apiRoot(&s, scp)
		if !v1 || root == "" {
			continue
		}
		out = append(out, Target{
			NFInstanceID: p.NFInstanceID,
			APIRoot:      root,
			// The values of the service "have precedence" over those of the
			// profile. Both are optional, and there is no default: without a
			// priority it comes last, without a capacity it has no weight.
			Priority: value(s.Priority, p.Priority, math.MaxUint16),
			Capacity: value(s.Capacity, p.Capacity, 0),
			UDMInfos: infos,
		})
	}
	return out
}

func value(service, profile *int, none int) int {
	for _, v := range []*int{service, profile} {
		if v != nil && *v >= 0 && *v <= math.MaxUint16 {
			return *v
		}
	}
	return none
}

// apiRoot returns scheme://host[:port][prefix], or "" if there is no address.
// Table 6.2.6.2.4-1 NOTE 1: "If TLS is used, the FQDN present in the NF Service
// Profile, if any; otherwise, the FQDN present in the NF Profile. If TLS is not
// used, the FQDN should be used if the NF Service Consumer uses Indirect
// Communication via an SCP; the FQDN or the IP address in the ipEndPoints
// attribute may be used if the NF Service Consumer uses Direct Communication."
func (p *discoveredProfile) apiRoot(s *discoveredService, scp bool) string {
	if s.Scheme != "http" && s.Scheme != "https" {
		return ""
	}
	type address struct {
		host string
		port int
	}
	port := 0 // for an address without one of its own
	var addresses []address
	for _, e := range s.IPEndPoints {
		if e.IPv4Address != "" {
			addresses = append(addresses, address{e.IPv4Address, e.Port})
		} else if e.IPv6Address != "" {
			addresses = append(addresses, address{e.IPv6Address, e.Port})
		}
		if port == 0 {
			port = e.Port
		}
	}
	if len(addresses) == 0 {
		for _, ip := range slices.Concat(p.IPv4Addresses, p.IPv6Addresses) {
			addresses = append(addresses, address{ip, port})
		}
	}
	addresses = slices.DeleteFunc(addresses, func(a address) bool { return net.ParseIP(a.host) == nil })

	fqdn := cmp.Or(s.FQDN, p.FQDN)
	var use address
	switch {
	case fqdn != "" && (s.Scheme == "https" || scp || len(addresses) == 0):
		use = address{fqdn, port}
	case len(addresses) > 0:
		// NOTE 6: "shall select one of these addresses randomly".
		use = addresses[rand.IntN(len(addresses))]
	default:
		return ""
	}
	if use.port < 0 || use.port > math.MaxUint16 {
		return ""
	}
	host := use.host
	if use.port != 0 { // else the default of the scheme (NOTE 5)
		host = net.JoinHostPort(host, strconv.Itoa(use.port))
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	root := s.Scheme + "://" + host + strings.TrimRight(s.APIPrefix, "/")
	// The host and the prefix come from another NF: they must be just that.
	u, err := url.Parse(root)
	if err != nil || u.Host != host || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		s.APIPrefix != "" && !strings.HasPrefix(s.APIPrefix, "/") {
		return ""
	}
	return root
}

// UDMInfo is TS 29.510 table 6.1.6.2.7-1.
type UDMInfo struct {
	GroupID           string            `json:"groupId"`
	SUPIRanges        []SUPIRange       `json:"supiRanges"`
	GPSIRanges        []json.RawMessage `json:"gpsiRanges"`
	ExternalGroups    []json.RawMessage `json:"externalGroupIdentifiersRanges"`
	RoutingIndicators []string          `json:"routingIndicators"`
}

// SUPIRange is table 6.1.6.2.9-1.
type SUPIRange struct {
	Start   string `json:"start"`
	End     string `json:"end"`
	Pattern string `json:"pattern"`
}

// ServesRoutingIndicator: "If not provided, the UDM can serve any Routing
// Indicator." TS 23.501 §6.3.8: with the default value "the UDM NF consumer can
// select any UDM instance within the home network". That is "0" (TS 23.003
// §2.2B).
func (t *Target) ServesRoutingIndicator(ri string) bool {
	return ri == "0" || len(t.UDMInfos) == 0 || slices.ContainsFunc(t.UDMInfos, func(i UDMInfo) bool {
		return len(i.RoutingIndicators) == 0 || slices.Contains(i.RoutingIndicators, ri)
	})
}

// ServesSUPI reports whether the instance serves the SUPI; known is false if
// only the NRF can tell. Table 6.1.6.2.7-1 NOTE 1: "If none of these parameters
// are provided, the UDM can serve [...] any SUPI", and with only a groupId "the
// SUPIs [...] served by this UDM instance is determined by the NRF".
func (t *Target) ServesSUPI(supi string) (serves, known bool) {
	if len(t.UDMInfos) == 0 {
		return true, true
	}
	known = true
	for _, i := range t.UDMInfos {
		switch {
		case len(i.SUPIRanges) > 0:
			for _, r := range i.SUPIRanges {
				in, ok := r.contains(supi)
				if in {
					return true, true
				}
				known = known && ok
			}
		case i.GroupID != "" || len(i.GPSIRanges) > 0 || len(i.ExternalGroups) > 0:
			known = false
		default:
			return true, true
		}
	}
	return false, known
}

// contains is ok unless the range cannot be read. "A SUPI value is considered
// part of the range if and only if the SUPI string fully matches the regular
// expression"; start and end "shall consist only of digits", for IMSIs.
func (r *SUPIRange) contains(supi string) (in, ok bool) {
	if r.Pattern != "" {
		re, err := regexp.Compile("^(?:" + r.Pattern + ")$")
		if err != nil {
			return false, false // ECMA-262 has more than Go
		}
		return re.MatchString(supi), true
	}
	imsi, isIMSI := strings.CutPrefix(supi, "imsi-")
	return isIMSI && len(imsi) == len(r.Start) && len(imsi) == len(r.End) && r.Start <= imsi && imsi <= r.End, true
}

// ctxMutex is a mutex whose wait ends with the context.
type ctxMutex chan struct{}

func newCtxMutex() ctxMutex { return make(ctxMutex, 1) }

func (m ctxMutex) lock(ctx context.Context) error {
	select {
	case m <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrNoAnswer, ctx.Err())
	}
}

func (m ctxMutex) unlock() { <-m }
