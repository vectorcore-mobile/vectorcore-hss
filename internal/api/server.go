package api

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/metrics"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/taccache"
	"github.com/svinson1121/vectorcore-hss/internal/version"
)

// CLRSender allows the API to trigger a Cancel-Location-Request via the
// Diameter layer without importing the diameter package directly.
type CLRSender interface {
	SendCLRByIMSI(ctx context.Context, imsi string) error
}

// IDRSender allows the API to push updated subscriber data to the serving MME.
type IDRSender interface {
	SendIDRByIMSI(ctx context.Context, imsi string) error
}

// PPRSender allows the API to push updated Non-3GPP-User-Data to the 3GPP AAA
// Server serving the subscriber (SWx PPR).
type PPRSender interface {
	SendPPRByIMSI(ctx context.Context, imsi string) error
}

// CxNotifier runs the HSS-initiated Cx procedures towards the S-CSCF
// (TS 29.228 §6.1.3 RTR, §6.2.2 PPR) when the API changes IMS data.
type CxNotifier interface {
	// IMSSubscriberDeleted sends RTR PERMANENT_TERMINATION in the background
	// for the row as it was before the delete.
	IMSSubscriberDeleted(sub models.IMSSubscriber)
	// IMSProfileChanged pushes the user profile (PPR) in the background.
	IMSProfileChanged(msisdn string)
	// IFCProfileChanged pushes the profile of every assigned subscriber that
	// uses the iFC profile.
	IFCProfileChanged(ifcProfileID int)
	// IMSDeregister is the operator's network initiated de-registration.
	IMSDeregister(ctx context.Context, msisdn string, reasonCode int) error
}

// CacheInvalidator allows the API to evict subscriber and APN cache entries
// when the underlying record is modified, ensuring Diameter handlers see
// fresh data instead of a stale in-process cache entry.
type CacheInvalidator interface {
	InvalidateCache(imsi string)
	InvalidateAPNCache(apnID int)
}

// ConnectedPeer describes a directly connected Diameter peer.
type ConnectedPeer struct {
	OriginHost  string `json:"origin_host" doc:"Diameter Origin-Host from CER"`
	OriginRealm string `json:"origin_realm" doc:"Diameter Origin-Realm from CER"`
	RemoteAddr  string `json:"remote_addr" doc:"Remote address (host:port)"`
	Transport   string `json:"transport" doc:"Transport protocol: tcp or sctp"`
}

// PeerLister returns a snapshot of directly connected Diameter peers.
type PeerLister interface {
	List() []ConnectedPeer
}

// ServicePeer describes a connected non-Diameter peer/client.
type ServicePeer struct {
	Name       string `json:"name" doc:"Peer name or identifier when known"`
	RemoteAddr string `json:"remote_addr" doc:"Remote address (host:port)"`
	Transport  string `json:"transport" doc:"Transport or protocol in use"`
}

// ServicePeerLister returns a snapshot of connected peers for a service.
type ServicePeerLister interface {
	List() []ServicePeer
}

// AuthFailureLister returns a snapshot of recent S6a AIR authentication failures.
type AuthFailureLister interface {
	RecentAuthFailures() []AuthFailure
}

// AuthFailure is a single failed S6a AIR attempt exposed by the API.
type AuthFailure struct {
	IMSI        string `json:"imsi"`
	Timestamp   string `json:"timestamp"`
	Reason      string `json:"reason"`
	PeerAddr    string `json:"peer_addr"`
	AuthScope   string `json:"auth_scope"`
	VisitedPLMN string `json:"visited_plmn"`
	VisitedMCC  string `json:"visited_mcc"`
	VisitedMNC  string `json:"visited_mnc"`
}

type Server struct {
	db           *gorm.DB
	log          *zap.Logger
	cfg          config.APIConfig
	clr          CLRSender           // nil when CLR is not wired (e.g. Diameter disabled)
	idr          IDRSender           // nil when S6a subscriber-data push is not wired
	ppr          PPRSender           // nil when SWx profile push is not wired
	cx           CxNotifier          // nil when Cx is not wired
	cache        CacheInvalidator    // nil when Diameter store is not wired
	tac          *taccache.Cache     // nil when TAC DB is disabled in config
	geored       GeoredManager       // nil when GeoRed is disabled
	peers        PeerLister          // nil when Diameter is not wired
	gsupPeers    ServicePeerLister   // nil when GSUP is not wired
	sbiPeers     ServicePeerLister   // nil when SBI is not wired
	authFailures AuthFailureLister   // nil when Diameter is not wired
	shRepo       ShRepositoryChanger // nil when Sh is not wired
}

// WithTAC attaches the TAC cache so API writes keep the cache in sync.
func (s *Server) WithTAC(c *taccache.Cache) *Server {
	s.tac = c
	return s
}

func New(db *gorm.DB, cfg config.APIConfig, log *zap.Logger) *Server {
	registerAuditCallbacks(db)
	return &Server{db: db, cfg: cfg, log: log}
}

// WithPeers attaches a Diameter peer lister so the API can expose connected peers.
func (s *Server) WithPeers(p PeerLister) *Server {
	s.peers = p
	return s
}

// WithGSUPPeers attaches a GSUP peer lister.
func (s *Server) WithGSUPPeers(p ServicePeerLister) *Server {
	s.gsupPeers = p
	return s
}

// WithSBIPeers attaches an SBI peer lister.
func (s *Server) WithSBIPeers(p ServicePeerLister) *Server {
	s.sbiPeers = p
	return s
}

// WithAuthFailures attaches an auth failure lister so the API can expose recent S6a failures.
func (s *Server) WithAuthFailures(a AuthFailureLister) *Server {
	s.authFailures = a
	return s
}

// WithShRepository attaches the Sh application for changes of repository
// data (assigned Sequence Number, Sh-Notif).
func (s *Server) WithShRepository(r ShRepositoryChanger) *Server {
	s.shRepo = r
	return s
}

// WithCLR attaches a CLR dispatcher to the API server.
func (s *Server) WithCLR(c CLRSender) *Server {
	s.clr = c
	return s
}

// WithPPR attaches a SWx PPR dispatcher to the API server.
func (s *Server) WithPPR(p PPRSender) *Server {
	s.ppr = p
	return s
}

// WithCx attaches the Cx RTR/PPR dispatcher to the API server.
func (s *Server) WithCx(c CxNotifier) *Server {
	s.cx = c
	return s
}

// WithIDR attaches an IDR dispatcher to the API server.
func (s *Server) WithIDR(i IDRSender) *Server {
	s.idr = i
	return s
}

// WithCache attaches a cache invalidator to the API server so that subscriber
// updates immediately evict stale cache entries in the Diameter store.
func (s *Server) WithCache(c CacheInvalidator) *Server {
	s.cache = c
	return s
}

func (s *Server) Start() error {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, req.ProtoMajor)
			next.ServeHTTP(ww, req.WithContext(WithAudit(req.Context())))
			elapsed := time.Since(start)
			path := req.URL.Path
			metrics.APIRequestsTotal.WithLabelValues(req.Method, path, strconv.Itoa(ww.Status())).Inc()
			metrics.APIRequestDuration.WithLabelValues(req.Method, path).Observe(elapsed.Seconds())
		})
	})

	// Prometheus scrape endpoint — stays at /metrics (outside versioned API)
	r.Handle("/metrics", promhttp.Handler())

	// React UI — served at /ui/ with SPA fallback routing
	r.Mount("/ui", uiHandler())
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusFound)
	})

	// All OAM REST endpoints live under /api/v1
	r.Route("/api/v1", func(sub chi.Router) {
		humaConfig := huma.DefaultConfig("VectorCore HSS API", version.APIVersion)
		humaConfig.Info.Description = "OAM REST API for the VectorCore Home Subscriber Server"
		// Tell Huma its base path so the docs page fetches /api/v1/openapi.yaml correctly.
		humaConfig.Servers = []*huma.Server{{URL: "/api/v1"}}
		api := humachi.New(sub, humaConfig)
		s.registerRoutes(api)
	})

	addr := net.JoinHostPort(s.cfg.BindAddress, strconv.Itoa(s.cfg.BindPort))
	srv := &http.Server{Addr: addr, Handler: s.auth(r)}

	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		s.log.Info("api: TLS listening", zap.String("addr", addr))
		return srv.ListenAndServeTLS(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
	}
	s.log.Info("api: listening", zap.String("addr", addr))
	return srv.ListenAndServe()
}

func (s *Server) registerRoutes(api huma.API) {
	registerAPNRoutes(s, api)
	registerAUCRoutes(s, api)
	registerAlgorithmProfileRoutes(s, api)
	registerSubscriberRoutes(s, api)
	registerIMSSubscriberRoutes(s, api)
	registerRepositoryDataRoutes(s, api)
	registerIFCProfileRoutes(s, api)
	registerEIRRoutes(s, api)
	registerEIRHistoryRoutes(s, api)
	registerRoamingRoutes(s, api)
	registerChargingRoutes(s, api)
	registerTFTRoutes(s, api)
	registerSubscriberRoutingRoutes(s, api)
	registerServingAPNRoutes(s, api)
	registerPGWIdentityRoutes(s, api)
	registerPDUSessionRoutes(s, api)
	registerSubscriberAttributeRoutes(s, api)
	registerEmergencySubscriberRoutes(s, api)
	registerTACRoutes(s, api)
	registerOperationLogRoutes(s, api)
	registerMetricsRoutes(s, api)
	registerBackupRoutes(s, api)
	registerVersionRoutes(api)
	registerSubscriberActionRoutes(s, api)
	if s.geored != nil {
		registerGeoredRoutes(s, api)
	}
	if s.peers != nil {
		registerDiameterPeersRoutes(s, api)
	}
	if s.gsupPeers != nil {
		registerGSUPPeersRoutes(s, api)
	}
	if s.sbiPeers != nil {
		registerSBIPeersRoutes(s, api)
	}
	if s.authFailures != nil {
		registerAuthFailureRoutes(s, api)
	}
}
