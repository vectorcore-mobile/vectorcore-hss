package repository

import (
	"context"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

var ErrNotFound = errorString("not found")

// ShRepositoryDataDecision is what the decide function of an Sh repository
// data update returns: Store the new data (SequenceNumber, ServiceData),
// Remove it, or neither (nothing changes).
type ShRepositoryDataDecision struct {
	Store  *models.ShRepositoryData
	Remove bool
}

// ErrUpdateInProgress means another writer holds the data being updated:
// TS 29.328 §6.1.2.1 step 5, "If there is an update of the data in progress".
var ErrUpdateInProgress = errorString("update in progress")

type errorString string

func (e errorString) Error() string { return string(e) }

type Repository interface {
	// AUC
	GetAUCByIMSI(ctx context.Context, imsi string) (*models.AUC, error)
	GetAUCByID(ctx context.Context, aucID int) (*models.AUC, error)
	// AtomicGetAndIncrementSQN adds delta to the stored SQN, the last one used,
	// and returns the row with the new value.
	AtomicGetAndIncrementSQN(ctx context.Context, aucID int, delta int64) (*models.AUC, error)
	ResyncSQN(ctx context.Context, aucID int, newSQN int64) error
	GetAlgorithmProfile(ctx context.Context, id int64) (*models.AlgorithmProfile, error)

	// APN
	GetAPNByID(ctx context.Context, apnID int) (*models.APN, error)
	// GetAPNsByIDs batches lookup for multiple APN IDs into one query, used
	// by ULR to avoid an N+1 query per subscriber APN. Order is not
	// guaranteed to match ids; missing IDs are simply absent from the result.
	GetAPNsByIDs(ctx context.Context, ids []int) ([]models.APN, error)

	// Subscriber
	GetSubscriberByIMSI(ctx context.Context, imsi string) (*models.Subscriber, error)
	GetSubscriberByMSISDN(ctx context.Context, msisdn string) (*models.Subscriber, error)
	UpdateServingMME(ctx context.Context, imsi string, update *ServingMMEUpdate) error
	UpdateServingSGSN(ctx context.Context, imsi string, update *ServingSGSNUpdate) error
	// UpdateServingAAA sets (or, with nil fields, clears) the 3GPP AAA Server
	// serving the subscriber on non-3GPP access.
	UpdateServingAAA(ctx context.Context, imsi string, update *ServingAAAUpdate) error
	UpdateServingVLR(ctx context.Context, imsi string, update *ServingVLRUpdate) error
	UpdateServingMSC(ctx context.Context, imsi string, update *ServingMSCUpdate) error
	// UpdateServingAMF returns ErrNotFound for an unknown subscriber.
	// It is a new registration (or none): the purge flag is cleared.
	UpdateServingAMF(ctx context.Context, imsi string, update *ServingAMFUpdate) error
	// ModifyServingAMF changes the purge flag and the stored registration of
	// servingAMF; nil is no change. ErrNotFound: another AMF has registered.
	ModifyServingAMF(ctx context.Context, imsi, servingAMF string, purged *bool, registration *string) error

	// PutAuthEvent stores the authentication status of a UE in a serving
	// network, and replaces the one before it (Nudm_UEAuthentication).
	PutAuthEvent(ctx context.Context, rec *models.AuthEvent) error
	// RemoveAuthEvent replaces the stored status with one that is not a
	// success. rec names it by IMSI, serving network and AuthEventID;
	// ErrNotFound if there is none.
	RemoveAuthEvent(ctx context.Context, rec *models.AuthEvent) error

	// 5G PDU session tracking (Nudm_UECM SMF registrations)
	UpsertServingPDUSession(ctx context.Context, rec *models.ServingPDUSession) error
	DeleteServingPDUSession(ctx context.Context, imsi string, pduSessionID int) error
	ListServingPDUSessions(ctx context.Context, imsi string) ([]models.ServingPDUSession, error)

	// IMS (Cx/Sh)
	GetIMSSubscriberByMSISDN(ctx context.Context, msisdn string) (*models.IMSSubscriber, error)
	GetIMSSubscriberByIMSI(ctx context.Context, imsi string) (*models.IMSSubscriber, error)
	UpdateIMSSCSCF(ctx context.Context, msisdn string, update *IMSSCSCFUpdate) error
	UpdateIMSPCSCF(ctx context.Context, msisdn string, update *IMSPCSCFUpdate) error
	GetIFCProfileByID(ctx context.Context, id int) (*models.IFCProfile, error)

	// Gx / Rx
	GetAPNByName(ctx context.Context, apnName string) (*models.APN, error)
	GetAllChargingRules(ctx context.Context) ([]models.ChargingRule, error)
	GetChargingRulesByNames(ctx context.Context, names []string) ([]models.ChargingRule, error)
	GetChargingRulesByIDs(ctx context.Context, ids []int) ([]models.ChargingRule, error)
	GetTFTsByGroupID(ctx context.Context, groupID int) ([]models.TFT, error)
	// A Gx session with SubscriberID 0 is that of an emergency APN for a UE
	// that is not a subscriber (models.EmergencyGxSession).
	UpsertServingAPN(ctx context.Context, record *models.ServingAPN) error
	DeleteServingAPNBySession(ctx context.Context, pcrfSessionID string) error
	GetServingAPNBySession(ctx context.Context, pcrfSessionID string) (*models.ServingAPN, error)
	GetServingAPNByIMSI(ctx context.Context, imsi string) (*models.ServingAPN, error)
	// GetServingAPNByIMSIAndAPN finds the active Gx session of the subscriber
	// with this IMSI on this APN (P-CSCF restoration binding, TS 29.214 §4.4.7).
	GetServingAPNByIMSIAndAPN(ctx context.Context, imsi, apn string) (*models.ServingAPN, error)
	GetServingAPNByMSISDN(ctx context.Context, msisdn string) (*models.ServingAPN, error)
	// GetServingAPNByIdentity finds an active Gx session by matching identity
	// against both imsi and msisdn columns in a single query. Used by the Rx
	// AAR handler where the P-CSCF may send any Subscription-ID type.
	GetServingAPNByIdentity(ctx context.Context, identity string) (*models.ServingAPN, error)
	GetServingAPNByUEIP(ctx context.Context, ueIP string) (*models.ServingAPN, error)
	// GetServingAPNByUEIPv6Prefix finds the Gx session whose PDN owns the
	// IPv6 /64 key (e.g. "2001:db8:1:2::/64").
	GetServingAPNByUEIPv6Prefix(ctx context.Context, prefix string) (*models.ServingAPN, error)

	// PGW identity per subscriber and APN (TS 29.273 PGW_UPDATE, TS 29.272 NOR).
	// The APN is normalised with models.PGWIdentityAPNKey on every call.
	// Upsert sets UpdatedAt to now unless the record already carries one
	// (GeoRed keeps the origin node's timestamp).
	UpsertPGWIdentity(ctx context.Context, rec *models.PGWIdentity) error
	GetPGWIdentity(ctx context.Context, subscriberID int, apn string) (*models.PGWIdentity, error)
	ListPGWIdentitiesBySubscriber(ctx context.Context, subscriberID int) ([]models.PGWIdentity, error)
	DeletePGWIdentity(ctx context.Context, subscriberID int, apn string) error

	// Subscriber Routing (static IP assignment)
	GetSubscriberRoutingBySubscriberAndAPN(ctx context.Context, subscriberID, apnID int) (*models.SubscriberRouting, error)
	// GetSubscriberRoutingsBySubscriberAndAPNs batches lookup for a
	// subscriber's static-IP routing across multiple APNs into one query,
	// used by ULR to avoid an N+1 query per subscriber APN.
	GetSubscriberRoutingsBySubscriberAndAPNs(ctx context.Context, subscriberID int, apnIDs []int) ([]models.SubscriberRouting, error)

	// Roaming
	GetRoamingRuleByMCCMNC(ctx context.Context, mcc, mnc string) (*models.RoamingRules, error)

	// Emergency subscribers (runtime state, written by Gx CCR)
	UpsertEmergencySubscriber(ctx context.Context, rec *models.EmergencySubscriber) error
	DeleteEmergencySubscriberByIMSI(ctx context.Context, imsi string) error

	// EIR (S13)
	ListEIR(ctx context.Context, out *[]models.EIR) error
	EIRNoMatchResponse() int
	UpsertIMSIIMEIHistory(ctx context.Context, imsi, imei, make, model string, matchResponseCode int) error

	// MWD (S6c — Message Waiting Data)
	StoreMWD(ctx context.Context, rec *models.MessageWaitingData) error
	GetMWDForIMSI(ctx context.Context, imsi string) ([]models.MessageWaitingData, error)
	DeleteMWD(ctx context.Context, imsi, scAddr string) error
	// ListMWDDueForAlertRetry returns up to limit MWD records whose subscriber
	// is SMS-registered on an MME and whose last alert attempt is absent or
	// older than attemptedBefore, never-attempted and oldest attempts first.
	ListMWDDueForAlertRetry(ctx context.Context, attemptedBefore time.Time, limit int) ([]models.MessageWaitingData, error)

	// Cache
	InvalidateCache(imsi string)
	InvalidateAPNCache(apnID int)

	// GeoRed — snapshot reads (full table scans, used only for resync).
	ListAllAUC(ctx context.Context) ([]models.AUC, error)
	ListAllSubscribers(ctx context.Context) ([]models.Subscriber, error)
	ListAllIMSSubscribers(ctx context.Context) ([]models.IMSSubscriber, error)
	ListAllServingAPN(ctx context.Context) ([]GeoredServingAPN, error)
	ListAllPGWIdentities(ctx context.Context) ([]models.PGWIdentity, error)

	// GeoRed — OAM record apply (used when receiving OAM events from peers).
	UpsertSubscriber(ctx context.Context, rec *models.Subscriber) error
	DeleteSubscriberByIMSI(ctx context.Context, imsi string) error
	UpsertAUC(ctx context.Context, rec *models.AUC) error
	DeleteAUCByID(ctx context.Context, id int) error
	UpsertAPN(ctx context.Context, rec *models.APN) error
	DeleteAPNByID(ctx context.Context, id int) error
	UpsertIMSSubscriber(ctx context.Context, rec *models.IMSSubscriber) error
	DeleteIMSSubscriberByMSISDN(ctx context.Context, msisdn string) error
	UpsertEIR(ctx context.Context, rec *models.EIR) error
	DeleteEIRByID(ctx context.Context, id int) error
}

// GeoredServingAPN is a serving_apn row joined with subscriber identity.
// Used exclusively by BuildSnapshot for GeoRed state replication.
type GeoredServingAPN struct {
	// NoSubscriber: see models.EmergencyGxSession. IMSI is empty.
	NoSubscriber  bool
	PCRFSessionID string
	IMSI          string
	MSISDN        *string
	APNID         *int
	APNName       *string
	PGWIP         *string
	UEIP          *string
	// PCEFRestoration, see models.ServingAPN.
	PCEFRestoration *bool
	PGWPeer         *string
	PGWRealm        *string
	UEIPv6Prefix    *string
	IPVersion       int
	Timestamp       *time.Time // ServingPGWTimestamp
	models.AccessInfo
}

// StoredTimestampRule says when an update of replicated state may replace the
// stored entry, by its timestamp. The store checks it in the UPDATE itself, so
// a registration handled at the same time is not lost. An entry without a
// stored timestamp is always replaced; an update without one replaces only
// such an entry.
type StoredTimestampRule int

const (
	// ReplaceAlways is the rule for this node's own changes.
	ReplaceAlways StoredTimestampRule = iota
	// ReplaceUnlessNewer keeps a newer stored entry: GeoRed events. Equal
	// timestamps are applied, as one request can publish more than one event.
	ReplaceUnlessNewer
	// ReplaceIfOlder also keeps a stored entry of the same time: GeoRed
	// snapshots.
	ReplaceIfOlder
)

type ServingMMEUpdate struct {
	ServingMME *string
	Realm      *string
	Peer       *string
	Timestamp  *time.Time
	// Rule compares Timestamp with the stored one.
	Rule                     StoredTimestampRule
	MMENumberForMTSMS        *string
	MMERegisteredForSMS      *bool
	MMEPCSCFRestoration      *bool // TS 29.272 table 7.3.10/2 bit 16
	SMSRegisterRequest       *int
	SMSRegistrationTimestamp *time.Time
	// Location fields decoded from User-Location-Info AVP or, for a purge,
	// from MME-Location-Information (optional). Without MCC the stored
	// location is kept, or deleted with ClearLocation.
	ClearLocation     bool
	MCC               *string
	MNC               *string
	TAC               *string
	ENodeBID          *string
	CellID            *string
	ECI               *string
	LocationTimestamp *time.Time
}

type ServingAAAUpdate struct {
	ServingAAA *string
	Realm      *string
	Timestamp  *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
}

type ServingSGSNUpdate struct {
	ServingSGSN *string
	Timestamp   *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
}

type ServingVLRUpdate struct {
	ServingVLR *string
	Timestamp  *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
}

type ServingMSCUpdate struct {
	ServingMSC *string
	Timestamp  *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
}

type ServingAMFUpdate struct {
	ServingAMF    *string
	AMFInstanceID *string
	Timestamp     *time.Time
	Registration  *string // JSON
}

type IMSSCSCFUpdate struct {
	SCSCF     *string
	Realm     *string
	Peer      *string
	Timestamp *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
	// RegState is the Cx registration state (models.IMSRegState*); nil
	// leaves the stored state unchanged.
	RegState *int
	// PrivateID is the Private Identity of the SAR or MAR that stored the
	// S-CSCF name; written with SCSCF (nil clears it).
	PrivateID *string
	// AuthPending is the authentication pending flag (TS 29.228 §3); nil
	// leaves the stored flag unchanged.
	AuthPending *bool
	// ReassignPending is the S-CSCF reassignment pending flag (TS 29.228
	// §3); nil leaves it unchanged.
	ReassignPending *bool
	// RestorationInfo is the S-CSCF Restoration Information (encoded
	// SCSCF-Restoration-Info AVP); nil leaves it unchanged, empty clears it.
	RestorationInfo *[]byte
}

type IMSPCSCFUpdate struct {
	PCSCF     *string
	Realm     *string
	Peer      *string
	Timestamp *time.Time
	// Rule compares Timestamp with the stored one.
	Rule StoredTimestampRule
}
