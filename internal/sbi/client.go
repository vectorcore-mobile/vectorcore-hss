package sbi

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"golang.org/x/net/http2"
)

const (
	RoutingModeDirect = "direct"
	RoutingModeSCP    = "scp"
)

// Client wraps outbound SBI HTTP behavior and centralizes route selection.
type Client struct {
	cfg             config.SBIClientConfig
	httpClientH2C   *http.Client
	httpClientHTTPS *http.Client
}

type RequestOptions struct {
	RequesterNFType       string
	RequesterNFInstanceID string
	TargetNFType          string
	TargetServiceName     string
	// TargetAPIRoot is the start of the target URL, if it has a path: scheme,
	// authority and "optional deployment-specific string".
	TargetAPIRoot string
	// Callback is the 3gpp-Sbi-Callback type of a notification or callback.
	Callback string
}

// NewClient fails only if a TLS file of the configuration cannot be used.
func NewClient(cfg config.SBIClientConfig) (*Client, error) {
	tlsConfig, err := clientTLS(cfg)
	if err != nil {
		return nil, err
	}
	mode := strings.TrimSpace(strings.ToLower(cfg.Mode))
	if mode == "" {
		mode = RoutingModeDirect
	}
	cfg.Mode = mode
	return &Client{
		cfg:             cfg,
		httpClientH2C:   newH2CClient(),
		httpClientHTTPS: newHTTPSClient(tlsConfig),
	}, nil
}

// Indirect reports whether the requests go through an SCP.
func (c *Client) Indirect() bool { return c.cfg.Mode == RoutingModeSCP }

func (c *Client) HTTPClient() *http.Client { return c.httpClientH2C }

func (c *Client) NewRequest(ctx context.Context, method, targetURL string, body io.Reader) (*http.Request, error) {
	return c.NewRequestWithOptions(ctx, method, targetURL, body, RequestOptions{})
}

func (c *Client) NewRequestWithOptions(ctx context.Context, method, targetURL string, body io.Reader, opts RequestOptions) (*http.Request, error) {
	switch c.cfg.Mode {
	case RoutingModeDirect:
		req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
		if err != nil {
			return nil, err
		}
		applyHeaders(req, opts)
		return req, nil
	case RoutingModeSCP:
		if strings.TrimSpace(c.cfg.SCPAddress) == "" {
			return nil, fmt.Errorf("sbi: routing mode scp requires sbi_client.scp_address")
		}
		return c.newSCPRequest(ctx, method, targetURL, body, opts)
	default:
		return nil, fmt.Errorf("sbi: unsupported routing mode %q", c.cfg.Mode)
	}
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("sbi: nil request")
	}
	switch strings.ToLower(req.URL.Scheme) {
	case "https":
		return c.httpClientHTTPS.Do(req)
	case "", "http":
		return c.httpClientH2C.Do(req)
	default:
		return nil, fmt.Errorf("sbi: unsupported URL scheme %q", req.URL.Scheme)
	}
}

func newH2CClient() *http.Client {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func newHTTPSClient(cfg *tls.Config) *http.Client {
	tr := &http2.Transport{TLSClientConfig: cfg}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (c *Client) newSCPRequest(ctx context.Context, method, targetURL string, body io.Reader, opts RequestOptions) (*http.Request, error) {
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("sbi: parse target URL: %w", err)
	}
	scp, err := url.Parse(c.cfg.SCPAddress)
	if err != nil {
		return nil, fmt.Errorf("sbi: parse SCP address: %w", err)
	}
	if target.Scheme == "" || target.Host == "" {
		return nil, fmt.Errorf("sbi: target URL must be absolute")
	}
	if scp.Scheme == "" || scp.Host == "" {
		return nil, fmt.Errorf("sbi: scp_address must be absolute")
	}

	// TS 29.500 §5.2.3.2.4: scheme "://" authority [ prefix ]. The SCP puts it
	// in the place of its own apiRoot (§6.10.2.4), so the prefix is not in the
	// path too.
	targetRoot, targetPath := target.Scheme+"://"+target.Host, target.Path
	if root := strings.TrimRight(opts.TargetAPIRoot, "/"); root != "" {
		u, err := url.Parse(root)
		if err != nil || u.Scheme != target.Scheme || u.Host != target.Host || !strings.HasPrefix(target.Path, u.Path+"/") {
			return nil, fmt.Errorf("sbi: target URL is not below its API root")
		}
		targetRoot, targetPath = root, strings.TrimPrefix(target.Path, u.Path)
	}

	routed := *scp
	routed.Path = joinURLPath(scp.Path, targetPath)
	routed.RawPath = ""
	routed.RawQuery = target.RawQuery
	routed.Fragment = ""

	req, err := http.NewRequestWithContext(ctx, method, routed.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("3gpp-Sbi-Target-apiRoot", targetRoot)
	if opts.TargetNFType != "" {
		req.Header.Set("3gpp-Sbi-Discovery-target-nf-type", opts.TargetNFType)
	}
	if opts.TargetServiceName != "" {
		req.Header.Set("3gpp-Sbi-Discovery-service-names", opts.TargetServiceName)
	}
	applyHeaders(req, opts)
	return req, nil
}

func applyHeaders(req *http.Request, opts RequestOptions) {
	if req == nil {
		return
	}
	// TS 29.500 §6.10.7: callbacks through an SCP "shall include a
	// 3gpp-Sbi-Callback header"; table 5.2.3.2.1-1: event notifications should
	// have it in direct communication too.
	if opts.Callback != "" {
		req.Header.Set("3gpp-Sbi-Callback", opts.Callback)
	}
	if ua := FormatRequesterUserAgent(opts.RequesterNFType, opts.RequesterNFInstanceID); ua != "" && req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", ua)
	}
}

func FormatRequesterUserAgent(nfType, nfInstanceID string) string {
	if nfType == "" {
		return ""
	}
	if nfInstanceID == "" {
		return nfType
	}
	return nfType + "-" + nfInstanceID
}

func joinURLPath(basePath, targetPath string) string {
	if basePath == "" || basePath == "/" {
		if targetPath == "" {
			return "/"
		}
		return targetPath
	}
	if targetPath == "" || targetPath == "/" {
		return basePath
	}
	return path.Join(basePath, targetPath)
}
