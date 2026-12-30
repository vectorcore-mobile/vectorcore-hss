package gx

import (
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"go.uber.org/zap"
)

// PeerLookup lets Gx find active peer connections.
type PeerLookup interface {
	GetConn(originHost string) (diam.Conn, bool)
}

type Handlers struct {
	store       repository.Repository
	log         *zap.Logger
	originHost  string
	originRealm string
	peers       PeerLookup
	pub         geored.TypedPublisher
	// timeout bounds the database context deadline for each CCR handler
	// call. Configurable via hss.Timeouts.GxSeconds.
	timeout time.Duration
	pcrf    config.PCRFConfig
	// onTerminated is told about every Gx session ended by CCR-T, so Rx
	// can abort the AF sessions bound to it (TS 29.214 §4.4.6.1).
	onTerminated func(gxSessionID string)
	// onRuleReport is told about the Charging-Rule-Reports of each CCR-U,
	// so Rx can inform the AF (TS 29.214 §4.4.6.2).
	onRuleReport func(gxSessionID string, reports []RuleReport)
	// onAccessReport is told about the access information of each CCR-U that
	// has news (TS 29.214 §4.4.6.4, §4.4.6.5).
	onAccessReport func(gxSessionID string, report AccessReport)
}

func NewHandlers(cfg *config.Config, store repository.Repository, log *zap.Logger, peers PeerLookup) *Handlers {
	timeout := time.Duration(cfg.Timeouts.GxSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &Handlers{
		store:       store,
		log:         log,
		originHost:  cfg.HSS.OriginHost,
		originRealm: cfg.HSS.OriginRealm,
		peers:       peers,
		pub:         geored.NoopTypedPublisher{},
		timeout:     timeout,
		pcrf:        cfg.PCRF,
	}
}

// OnRuleReport registers f to be called with the Charging-Rule-Reports of
// each CCR-U (TS 29.212 §4.5.6, §4.5.12). f must not block: the CCA waits.
func (h *Handlers) OnRuleReport(f func(gxSessionID string, reports []RuleReport)) *Handlers {
	h.onRuleReport = f
	return h
}

// OnAccessReport registers f to be called with the news about the access of a
// Gx session in a CCR-U. f must not block: the CCA waits.
func (h *Handlers) OnAccessReport(f func(gxSessionID string, report AccessReport)) *Handlers {
	h.onAccessReport = f
	return h
}

// OnSessionTerminated registers f to be called with the Session-Id of each
// Gx session ended by CCR-T, after the CCA is built.
func (h *Handlers) OnSessionTerminated(f func(gxSessionID string)) *Handlers {
	h.onTerminated = f
	return h
}

// WithGeored attaches a GeoRed publisher to the Gx handler.
func (h *Handlers) WithGeored(pub geored.TypedPublisher) *Handlers {
	h.pub = pub
	return h
}
