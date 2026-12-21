package sh

import (
	"context"
	"sync"

	"github.com/fiorix/go-diameter/v4/diam"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// PeerLookup lets Sh send PNR to registered Application Servers.
type PeerLookup interface {
	GetConn(originHost string) (diam.Conn, bool)
}

type Handlers struct {
	store       repository.Repository
	log         *zap.Logger
	originHost  string
	originRealm string
	mcc         string
	mnc         string
	peers       PeerLookup
	// legacyPrefixedMSISDN also accepts the length | NOA | TBCD User-Identity
	// MSISDN form (sh.msisdn_encoding: legacy_prefixed).
	legacyPrefixedMSISDN bool
	// pendingPNR maps Diameter Session-ID to the original outbound request
	// context so PNA answers can be correlated and logged accurately.
	pendingPNR sync.Map
	// authorizedRealms is hss.ShAuthorizedRealms: the Application Server
	// Origin-Realms, besides originRealm, given every Sh permission.
	authorizedRealms []string
	// repoData is the Sh repository data store (TS 29.328 §7.6.1); nil when
	// the store does not implement it.
	repoData RepositoryDataStore
}

// RepositoryDataStore holds Sh repository data, implemented by the
// postgres.Store (PostgreSQL and SQLite). Based on itskimffs/vectorcore-hss
// commit 1d61c77.
type RepositoryDataStore interface {
	// GetShRepositoryData returns the data of one subscriber and
	// Service-Indication, or repository.ErrNotFound.
	GetShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string) (*models.ShRepositoryData, error)
	// UpdateShRepositoryData changes the data of one subscriber and
	// Service-Indication as decide says, or returns
	// repository.ErrUpdateInProgress (TS 29.328 §6.1.2.1 step 5).
	UpdateShRepositoryData(ctx context.Context, imsSubscriberID int, serviceIndication string,
		decide func(current *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error)) error
}

func NewHandlers(cfg *config.Config, store repository.Repository, log *zap.Logger, peers PeerLookup) *Handlers {
	return &Handlers{
		store:       store,
		log:         log,
		originHost:  cfg.HSS.OriginHost,
		originRealm: cfg.HSS.OriginRealm,
		mcc:         cfg.HSS.MCC,
		mnc:         cfg.HSS.MNC,
		peers:       peers,

		legacyPrefixedMSISDN: cfg.Sh.MSISDNEncoding == config.MSISDNEncodingLegacyPrefixed,
		authorizedRealms:     cfg.HSS.ShAuthorizedRealms,
		repoData:             repoDataOf(store),
	}
}

func repoDataOf(store repository.Repository) RepositoryDataStore {
	if r, ok := store.(RepositoryDataStore); ok {
		return r
	}
	return nil
}
