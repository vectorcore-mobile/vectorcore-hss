package sbi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
)

// fallbackHeartbeat is used only if the NRF does not give an interval, which it
// has to do (see takeInterval). It is our value; 3GPP defines none. We propose
// no heartBeatTimer: it "may be included in the registration request" (TS
// 29.510 table 6.1.6.2.2-1), and without it the NRF uses its own setting.
const fallbackHeartbeat = 60 * time.Second

// PLMN identifies a 3GPP Public Land Mobile Network by MCC and MNC.
type PLMN struct {
	MCC string `json:"mcc"`
	MNC string `json:"mnc"`
}

type NFService struct {
	ServiceInstanceID string       `json:"serviceInstanceId"`
	ServiceName       string       `json:"serviceName"`
	Versions          []APIVersion `json:"versions"`
	Scheme            string       `json:"scheme"`
	NFServiceStatus   string       `json:"nfServiceStatus"`
	Priority          *int         `json:"priority,omitempty"`
	Capacity          *int         `json:"capacity,omitempty"`
	IPEndPoints       []IPEndPoint `json:"ipEndPoints"`
	// AllowedNFTypes prevails over that of the profile: TS 29.510 table
	// 6.1.6.2.3-1 NOTE 5.
	AllowedNFTypes []string `json:"allowedNfTypes,omitempty"`
	FQDN           string   `json:"fqdn,omitempty"`
}

type APIVersion struct {
	APIVersionInURI string `json:"apiVersionInUri"`
	APIFullVersion  string `json:"apiFullVersion"`
}

type IPEndPoint struct {
	IPv4Address string `json:"ipv4Address"`
	Port        int    `json:"port"`
}

type NFProfile struct {
	NFInstanceID   string      `json:"nfInstanceId"`
	NFInstanceName string      `json:"nfInstanceName"`
	NFType         string      `json:"nfType"`
	NFStatus       string      `json:"nfStatus"`
	Priority       *int        `json:"priority,omitempty"`
	Capacity       *int        `json:"capacity,omitempty"`
	PLMNList       []PLMN      `json:"plmnList,omitempty"`
	FQDN           string      `json:"fqdn,omitempty"`
	IPv4Addresses  []string    `json:"ipv4Addresses"`
	AllowedNFTypes []string    `json:"allowedNfTypes"` // set by NewNRFRegistrar
	UDRInfo        *UDRInfo    `json:"udrInfo,omitempty"`
	NFServices     []NFService `json:"nfServices"`
}

// UDRInfo is TS 29.510 table 6.1.6.2.6-1.
type UDRInfo struct {
	SupportedDataSets []string `json:"supportedDataSets,omitempty"`
}

// PLMNListFromConfig returns a single-entry PLMN list if both mcc and mnc are
// non-empty, or nil otherwise (causing the NRF to default to its own PLMN —
// which is wrong for home-PLMN UDM/PCF discovery).
func PLMNListFromConfig(mcc, mnc string) []PLMN {
	if mcc == "" || mnc == "" {
		return nil
	}
	return []PLMN{{MCC: mcc, MNC: mnc}}
}

// MakeService describes one service, versions being URI versions such as "v1".
//
// There is no apiPrefix: TS 29.510 table 6.1.6.2.3-1 has it for "optional path
// segment(s)" of the apiRoot, in front of the API name (TS 29.501 §4.4.1), and
// we have none. apiFullVersion has the form MAJOR.MINOR.PATCH (§4.3.1.1).
func MakeService(name, scheme, ip string, port int, versions []string) NFService {
	var vers []APIVersion
	for _, v := range versions {
		vers = append(vers, APIVersion{APIVersionInURI: v, APIFullVersion: strings.TrimPrefix(v, "v") + ".0.0"})
	}
	return NFService{
		ServiceInstanceID: name,
		ServiceName:       name,
		Versions:          vers,
		Scheme:            scheme,
		NFServiceStatus:   "REGISTERED",
		IPEndPoints:       []IPEndPoint{{IPv4Address: ip, Port: port}},
		// The table that the check of client certificates uses too. Not the
		// SCP, which may do all there: it is no consumer, and asks the NRF for
		// others.
		AllowedNFTypes: slices.Clone(consumers[name]),
	}
}

type NRFRegistrar struct {
	nfName     string
	nrfAddress string
	instanceID string
	profile    NFProfile
	log        *zap.Logger
	peers      *peertracker.Tracker
	client     *Client

	ctx    context.Context // ends with Deregister
	cancel context.CancelFunc
	mu     sync.Mutex // one PUT or DELETE at a time
	sent   bool       // a PUT was sent, so the NRF may have the profile

	intervalMu sync.Mutex
	interval   time.Duration
}

func NewNRFRegistrar(nfName, nrfAddress, instanceID string, profile NFProfile, log *zap.Logger, peers *peertracker.Tracker, client *Client) *NRFRegistrar {
	profile.NFServices = slices.Clone(profile.NFServices)
	// Table 6.1.6.2.2-1: "Type of the NFs allowed to access the NF instance":
	// those of any service. An NRF may check this list before that of the
	// service (Open5GS v2.8.0 does), so a type missing here loses the service.
	profile.AllowedNFTypes = nil
	for _, svc := range profile.NFServices {
		for _, t := range svc.AllowedNFTypes {
			if !slices.Contains(profile.AllowedNFTypes, t) {
				profile.AllowedNFTypes = append(profile.AllowedNFTypes, t)
			}
		}
	}
	for i := range profile.NFServices {
		// TS 29.510 table 6.1.6.2.2-1: priority and capacity of the service
		// have precedence over those of the profile. An NRF may add its own
		// to a service without them (Open5GS does: 0 and 100), and ours would
		// have no effect. All services of an NF have the same.
		profile.NFServices[i].Priority = profile.Priority
		profile.NFServices[i].Capacity = profile.Capacity
		// Table 6.1.6.2.3-1 NOTE 8: with https "FQDN shall be provided in the
		// NF Service profile or in NF Profile". In both, because Open5GS
		// (v2.8.0) connects to a service by the name of the service only.
		profile.NFServices[i].FQDN = profile.FQDN
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &NRFRegistrar{
		nfName:     nfName,
		nrfAddress: nrfAddress,
		instanceID: instanceID,
		profile:    profile,
		log:        log,
		peers:      peers,
		client:     client,
		interval:   fallbackHeartbeat,
		ctx:        ctx,
		cancel:     cancel,
	}
}

func (r *NRFRegistrar) Client() *Client { return r.client }

func (r *NRFRegistrar) Start() {
	if r.nrfAddress == "" {
		r.log.Info(fmt.Sprintf("%s: NRF address not configured, skipping registration", r.nfName))
		return
	}

	holdoff := r.client.cfg.ReconnectHoldoffTime
	if holdoff <= 0 {
		holdoff = 2 * time.Second
	}
	for {
		err := r.Register()
		if r.ctx.Err() != nil {
			return // deregistered
		}
		if err != nil {
			r.log.Warn(fmt.Sprintf("%s: NRF registration failed, retrying", r.nfName),
				zap.Error(err), zap.Duration("holdoff", holdoff))
			select {
			case <-time.After(holdoff):
			case <-r.ctx.Done():
				return
			}
			continue
		}
		r.log.Info(fmt.Sprintf("%s: registered with NRF", r.nfName),
			zap.String("instance_id", r.instanceID),
			zap.String("nrf", r.nrfAddress),
		)
		break
	}

	go r.Heartbeat()
}

func (r *NRFRegistrar) Register() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return err
	}
	r.sent = true
	body, _ := json.Marshal(r.profile)
	endpoint := fmt.Sprintf("%s/nnrf-nfm/v1/nf-instances/%s", r.nrfAddress, r.profile.NFInstanceID)
	req, err := r.client.NewRequestWithOptions(r.ctx, "PUT", endpoint, bytes.NewReader(body), RequestOptions{
		RequesterNFType:       r.profile.NFType,
		RequesterNFInstanceID: r.profile.NFInstanceID,
		TargetNFType:          "NRF",
		TargetServiceName:     "nnrf-nfm",
	})
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", FormatRequesterUserAgent(r.profile.NFType, r.profile.NFInstanceID))
	resp, err := r.client.Do(req)
	if err != nil {
		r.removePeer("NRF", r.nrfAddress)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		r.removePeer("NRF", r.nrfAddress)
		return fmt.Errorf("NRF returned %d: %s", resp.StatusCode, b)
	}
	r.takeInterval(resp)
	r.addPeer("NRF", r.nrfAddress)
	return nil
}

func (r *NRFRegistrar) Heartbeat() {
	patch := []map[string]interface{}{
		{"op": "replace", "path": "/nfStatus", "value": "REGISTERED"},
	}
	body, _ := json.Marshal(patch)
	endpoint := fmt.Sprintf("%s/nnrf-nfm/v1/nf-instances/%s", r.nrfAddress, r.profile.NFInstanceID)
	for {
		select {
		case <-time.After(r.heartbeatInterval()):
			r.heartbeatOnce(r.ctx, endpoint, body)
		case <-r.ctx.Done():
			return
		}
	}
}

func (r *NRFRegistrar) heartbeatInterval() time.Duration {
	r.intervalMu.Lock()
	defer r.intervalMu.Unlock()
	return r.interval
}

// takeInterval takes over the heartBeatTimer of a profile in an answer of the
// NRF. TS 29.510 table 6.1.6.2.2-1: "If the proposed heartbeat time is
// acceptable by the NRF [...] it shall use the same value [...]; otherwise the
// NRF shall override the value". §5.2.2.3.2: a changed interval comes "in the
// response of the next periodic heart-beat interaction".
func (r *NRFRegistrar) takeInterval(resp *http.Response) {
	var p struct {
		HeartBeatTimer int `json:"heartBeatTimer"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p) != nil || p.HeartBeatTimer < 1 || p.HeartBeatTimer > 86400 {
		return // no profile, or no usable value: keep the present one
	}
	r.intervalMu.Lock()
	defer r.intervalMu.Unlock()
	r.interval = time.Duration(p.HeartBeatTimer) * time.Second
}

// Deregister stops the heartbeat and removes the profile from the NRF: "a
// DELETE request to the resource URI representing the NF Instance. The request
// body shall be empty" (TS 29.510 §5.2.2.4.1). The NRF then tells the
// subscribed NFs at once, and does not have to wait for missing heartbeats.
func (r *NRFRegistrar) Deregister(ctx context.Context) error {
	r.cancel() // also ends a PUT or PATCH under way; no new PUT after this
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sent {
		return nil
	}
	endpoint := fmt.Sprintf("%s/nnrf-nfm/v1/nf-instances/%s", r.nrfAddress, r.profile.NFInstanceID)
	req, err := r.client.NewRequestWithOptions(ctx, "DELETE", endpoint, nil, RequestOptions{
		RequesterNFType:       r.profile.NFType,
		RequesterNFInstanceID: r.profile.NFInstanceID,
		TargetNFType:          "NRF",
		TargetServiceName:     "nnrf-nfm",
	})
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", FormatRequesterUserAgent(r.profile.NFType, r.profile.NFInstanceID))
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 404: the NRF does not have the profile (any more), which is what we want.
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("NRF returned %d", resp.StatusCode)
	}
	r.removePeer("NRF", r.nrfAddress)
	r.log.Info(fmt.Sprintf("%s: deregistered from NRF", r.nfName), zap.String("instance_id", r.instanceID))
	return nil
}

// Registration is the NRF registration of one NF. The NF starts it in a
// goroutine of its own; Deregister can come at any time, also before that.
type Registration struct {
	mu     sync.Mutex
	r      *NRFRegistrar
	closed bool
}

// Start registers, blocks until that succeeds and starts the heartbeat. It
// returns false if the NF was deregistered.
func (g *Registration) Start(r *NRFRegistrar) bool {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return false
	}
	g.r = r
	g.mu.Unlock()
	r.Start()
	return r.ctx.Err() == nil
}

// Deregister removes the NF from the NRF, if it was registered.
func (g *Registration) Deregister(ctx context.Context) {
	g.mu.Lock()
	g.closed = true
	r := g.r
	g.mu.Unlock()
	if r == nil {
		return
	}
	if err := r.Deregister(ctx); err != nil {
		r.log.Warn(fmt.Sprintf("%s: NRF deregistration failed", r.nfName), zap.Error(err))
	}
}

func (r *NRFRegistrar) heartbeatOnce(ctx context.Context, endpoint string, body []byte) {
	req, err := r.client.NewRequestWithOptions(ctx, "PATCH", endpoint, bytes.NewReader(body), RequestOptions{
		RequesterNFType:       r.profile.NFType,
		RequesterNFInstanceID: r.profile.NFInstanceID,
		TargetNFType:          "NRF",
		TargetServiceName:     "nnrf-nfm",
	})
	if err != nil {
		r.removePeer("NRF", r.nrfAddress)
		r.log.Warn(fmt.Sprintf("%s: NRF heartbeat request build failed", r.nfName), zap.Error(err))
		return
	}
	req.Header.Set("Content-Type", "application/json-patch+json")
	req.Header.Set("User-Agent", FormatRequesterUserAgent(r.profile.NFType, r.profile.NFInstanceID))
	resp, err := r.client.Do(req)
	if err != nil {
		r.removePeer("NRF", r.nrfAddress)
		r.log.Warn(fmt.Sprintf("%s: NRF heartbeat failed", r.nfName), zap.Error(err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		r.removePeer("NRF", r.nrfAddress)
		r.log.Warn(fmt.Sprintf("%s: NRF heartbeat lost registration, re-registering", r.nfName))
		if err := r.Register(); err != nil {
			r.log.Warn(fmt.Sprintf("%s: NRF re-registration failed", r.nfName), zap.Error(err))
		}
		return
	}
	if resp.StatusCode >= 400 {
		r.removePeer("NRF", r.nrfAddress)
		r.log.Warn(fmt.Sprintf("%s: NRF heartbeat returned error", r.nfName), zap.Int("status", resp.StatusCode))
		return
	}
	if resp.StatusCode == http.StatusOK { // 204 has no profile
		r.takeInterval(resp)
	}
	r.addPeer("NRF", r.nrfAddress)
}

func (r *NRFRegistrar) addPeer(name, rawURL string) {
	if r.peers == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	transport := "h2c"
	if u.Scheme == "https" {
		transport = "https/h2"
	}
	r.peers.Add(peertracker.Peer{Name: name, RemoteAddr: u.Host, Transport: transport})
}

func (r *NRFRegistrar) removePeer(_ string, rawURL string) {
	if r.peers == nil {
		return
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}
	r.peers.Remove(u.Host)
}
