package zh

import (
	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"go.uber.org/zap"
)

type Handlers struct {
	store       repository.Repository
	log         *zap.Logger
	originHost  string
	originRealm string
	pub         geored.TypedPublisher
}

func NewHandlers(cfg *config.Config, store repository.Repository, log *zap.Logger) *Handlers {
	return &Handlers{
		store:       store,
		log:         log,
		originHost:  cfg.HSS.OriginHost,
		originRealm: cfg.HSS.OriginRealm,
		pub:         geored.NoopTypedPublisher{},
	}
}

// WithGeored sets the GeoRed publisher: SQN changes made by a Zh MAR (a new
// vector, or a re-synchronisation) go to the other nodes, as for Cx and S6a.
func (h *Handlers) WithGeored(pub geored.TypedPublisher) *Handlers {
	h.pub = pub
	return h
}
