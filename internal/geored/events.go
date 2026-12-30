package geored

// events.go -- Event type constants, payload structs, and the Publisher interface.
//
// All GeoRed state changes flow through the Publisher interface. Handlers and
// store methods call Publish() after every successful write; the Manager fans
// the event out to all configured peers asynchronously.

import (
	"encoding/json"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// EventType identifies the kind of state change being replicated.
type EventType string

const (
	// Dynamic state events — fired by Diameter / GSUP handlers.
	EventSQNUpdate     EventType = "sqn_update"
	EventServingMME    EventType = "serving_mme"
	EventServingSGSN   EventType = "serving_sgsn"
	EventServingVLR    EventType = "serving_vlr"
	EventServingMSC    EventType = "serving_msc"
	EventIMSSCSCF      EventType = "ims_scscf"
	EventIMSPCSCF      EventType = "ims_pcscf"
	EventGxSessionAdd  EventType = "gx_session_add"
	EventGxSessionDel  EventType = "gx_session_del"
	// Non-3GPP / handover state (TS 29.273 SWx, TS 29.272 NOR).
	EventServingAAA     EventType = "serving_aaa"
	EventPGWIdentityPut EventType = "pgw_identity_put"
	EventPGWIdentityDel EventType = "pgw_identity_del"

	// Sh repository data and subscriptions (TS 29.328 §7.6.1, §6.1.3),
	// fired by the Sh handlers on the node where the change happens.
	EventShRepositoryData    EventType = "sh_repository_data"
	EventShSubscription      EventType = "sh_subscription"
	EventShSubscriptionsOfAS EventType = "sh_subscriptions_of_as_del"

	// OAM events — fired by API write handlers.
	EventSubscriberPut EventType = "subscriber_put"
	EventSubscriberDel EventType = "subscriber_del"
	EventAUCPut        EventType = "auc_put"
	EventAUCDel        EventType = "auc_del"
	EventAPNPut        EventType = "apn_put"
	EventAPNDel        EventType = "apn_del"
	EventIMSSubPut     EventType = "ims_sub_put"
	EventIMSSubDel     EventType = "ims_sub_del"
	EventEIRPut        EventType = "eir_put"
	EventEIRDel        EventType = "eir_del"
)

// Event is a single replication unit sent between peers.
type Event struct {
	Type      EventType       `json:"type"`
	Timestamp time.Time       `json:"timestamp"`
	Payload   json.RawMessage `json:"payload"`
}

// Batch is the wire format for a single HTTP push — multiple events in one request.
type Batch struct {
	Source string  `json:"source"` // sending node_id, used for loop prevention
	Events []Event `json:"events"`
}

// ── Payload structs ───────────────────────────────────────────────────────────

type PayloadSQNUpdate struct {
	AUCID int   `json:"auc_id"`
	SQN   int64 `json:"sqn"`
}

type PayloadServingMME struct {
	IMSI              string     `json:"imsi"`
	ServingMME        *string    `json:"serving_mme"`
	ServingMMERealm   *string    `json:"serving_mme_realm"`
	ServingMMEPeer    *string    `json:"serving_mme_peer"`
	Timestamp         *time.Time `json:"timestamp"`
	MCC               *string    `json:"mcc,omitempty"`
	MNC               *string    `json:"mnc,omitempty"`
	TAC               *string    `json:"tac,omitempty"`
	ENodeBID          *string    `json:"enodeb_id,omitempty"`
	CellID            *string    `json:"cell_id,omitempty"`
	ECI               *string    `json:"eci,omitempty"`
	LocationTimestamp *time.Time `json:"location_timestamp,omitempty"`
	// LocationCleared: this node has no last seen location, the peer deletes
	// its own. Older nodes ignore it.
	LocationCleared bool `json:"location_cleared,omitempty"`
	// MMEPCSCFRestoration, see models.Subscriber.
	MMEPCSCFRestoration *bool `json:"mme_pcscf_restoration,omitempty"`
	// The MME's registration for SMS (TS 29.272 §5.2.1.1.3: the HSS "shall
	// register the MME for SMS, store the "MME number for MT SMS""). It
	// belongs to the serving MME and is replaced with it: absent means none.
	MMENumberForMTSMS        *string    `json:"mme_number_for_mt_sms,omitempty"`
	MMERegisteredForSMS      *bool      `json:"mme_registered_for_sms,omitempty"`
	SMSRegisterRequest       *int       `json:"sms_register_request,omitempty"`
	SMSRegistrationTimestamp *time.Time `json:"sms_registration_timestamp,omitempty"`
}

type PayloadServingSGSN struct {
	IMSI        string     `json:"imsi"`
	ServingSGSN *string    `json:"serving_sgsn"`
	Timestamp   *time.Time `json:"timestamp"`
}

type PayloadServingVLR struct {
	IMSI       string     `json:"imsi"`
	ServingVLR *string    `json:"serving_vlr"`
	Timestamp  *time.Time `json:"timestamp"`
}

type PayloadServingMSC struct {
	IMSI       string     `json:"imsi"`
	ServingMSC *string    `json:"serving_msc"`
	Timestamp  *time.Time `json:"timestamp"`
}

type PayloadIMSSCSCF struct {
	MSISDN    string     `json:"msisdn"`
	SCSCF     *string    `json:"scscf"`
	Realm     *string    `json:"realm"`
	Peer      *string    `json:"peer"`
	Timestamp *time.Time `json:"timestamp"`
	// RegState is the Cx registration state (models.IMSRegState*). Absent
	// from older peers: the receiver then leaves its stored state unchanged.
	RegState *int `json:"reg_state,omitempty"`
	// PrivateID is the Private Identity of the SAR or MAR that stored the
	// S-CSCF name, written together with SCSCF.
	PrivateID *string `json:"private_id,omitempty"`
	// AuthPending is the authentication pending flag (TS 29.228 §3). Absent
	// from older peers, or when unchanged: the receiver leaves it as it is.
	AuthPending *bool `json:"auth_pending,omitempty"`
	// ReassignPending is the S-CSCF reassignment pending flag and
	// RestorationInfo the S-CSCF Restoration Information (TS 29.228 §3,
	// §7.21). Absent: unchanged; RestorationInfo empty: cleared.
	ReassignPending *bool   `json:"reassign_pending,omitempty"`
	RestorationInfo *[]byte `json:"restoration_info,omitempty"`
}

type PayloadIMSPCSCF struct {
	MSISDN    string     `json:"msisdn"`
	PCSCF     *string    `json:"pcscf"`
	Realm     *string    `json:"realm"`
	Peer      *string    `json:"peer"`
	Timestamp *time.Time `json:"timestamp"`
}

type PayloadGxSessionAdd struct {
	PCRFSessionID string     `json:"pcrf_session_id"`
	IMSI          string     `json:"imsi"`
	MSISDN        *string    `json:"msisdn,omitempty"`
	APNID         *int       `json:"apn_id,omitempty"`
	APNName       *string    `json:"apn_name,omitempty"`
	PGWIP         *string    `json:"pgw_ip,omitempty"`
	UEIP          *string    `json:"ue_ip,omitempty"`
	Timestamp     *time.Time `json:"timestamp,omitempty"`
	// PCEFRestoration, see models.ServingAPN.
	PCEFRestoration *bool `json:"pcef_restoration,omitempty"`
	// The PCEF peer and its realm (the Gx RAR goes there) and the IPv6
	// prefix: without them a node cannot bind an Rx session to this Gx
	// session (TS 29.213 §5.2). Timestamp is the time of the last CCR.
	PGWPeer      *string `json:"pgw_peer,omitempty"`
	PGWRealm     *string `json:"pgw_realm,omitempty"`
	UEIPv6Prefix *string `json:"ue_ipv6_prefix,omitempty"`
	IPVersion    int     `json:"ip_version,omitempty"`
	// NoSubscriber: an emergency session of a UE that is not a subscriber
	// (models.EmergencyGxSession). Older nodes find no subscriber and skip it.
	NoSubscriber bool `json:"no_subscriber,omitempty"`
	models.AccessInfo
}

// PayloadServingAAA sets the 3GPP AAA Server serving the subscriber; nil
// ServingAAA clears it.
type PayloadServingAAA struct {
	IMSI            string     `json:"imsi"`
	ServingAAA      *string    `json:"serving_aaa"`
	ServingAAARealm *string    `json:"serving_aaa_realm"`
	Timestamp       *time.Time `json:"timestamp"`
}

// PayloadPGWIdentity is a stored PDN GW identity keyed by IMSI + APN
// (subscriber_id is node-local).
type PayloadPGWIdentity struct {
	IMSI              string    `json:"imsi"`
	APN               string    `json:"apn"`
	ContextIdentifier *uint32   `json:"context_identifier,omitempty"`
	MIPHomeAgentHost  *string   `json:"mip_home_agent_host,omitempty"`
	MIPHomeAgentRealm *string   `json:"mip_home_agent_realm,omitempty"`
	MIPHomeAgentIPv4  *string   `json:"mip_home_agent_ipv4,omitempty"`
	MIPHomeAgentIPv6  *string   `json:"mip_home_agent_ipv6,omitempty"`
	VisitedNetworkID  *string   `json:"visited_network_id,omitempty"`
	Source            string    `json:"source"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type PayloadPGWIdentityDel struct {
	IMSI string `json:"imsi"`
	APN  string `json:"apn"`
}

type PayloadGxSessionDel struct {
	PCRFSessionID string `json:"pcrf_session_id"`
}

// PayloadShRepositoryData is the repository data of an IMS subscriber
// (keyed by MSISDN: subscriber IDs are node-local) for one
// Service-Indication. ServiceData nil: removed, and the subscriptions to it
// with it. LastModified is the time of the change; the newer one wins.
type PayloadShRepositoryData struct {
	MSISDN            string    `json:"msisdn"`
	ServiceIndication string    `json:"service_indication"`
	SequenceNumber    int       `json:"sequence_number"`
	ServiceData       *string   `json:"service_data,omitempty"`
	LastModified      time.Time `json:"last_modified"`
}

// PayloadShSubscription is one Sh subscription (models.ShSubscription), keyed
// by MSISDN, Data-Reference, Service-Indication, Origin-Host and User
// Identity. Deleted: unsubscribed or expired. The newer LastModified wins.
type PayloadShSubscription struct {
	MSISDN            string     `json:"msisdn"`
	DataReference     int        `json:"data_reference"`
	ServiceIndication string     `json:"service_indication"`
	OriginHost        string     `json:"origin_host"`
	OriginRealm       string     `json:"origin_realm,omitempty"`
	UserIdentity      string     `json:"user_identity"`
	UserName          *string    `json:"user_name,omitempty"`
	ExpiryTime        *time.Time `json:"expiry_time,omitempty"`
	LastModified      time.Time  `json:"last_modified"`
	Deleted           bool       `json:"deleted,omitempty"`
}

// PayloadShSubscriptionsOfAS removes the subscriptions an AS made for one
// User Identity (a PNA with DIAMETER_ERROR_USER_UNKNOWN, TS 29.328 §6.1.4.1).
type PayloadShSubscriptionsOfAS struct {
	OriginHost   string `json:"origin_host"`
	UserIdentity string `json:"user_identity"`
}

// OAM payloads carry the full JSON-serialised model object so the peer can
// upsert or delete it directly. We use json.RawMessage to avoid importing
// models here (would create a cycle since models has no knowledge of geored).
type PayloadOAMPut struct {
	Record json.RawMessage `json:"record"`
	// PreviousKey is set when the change gave the record another key: the
	// IMSI of a subscriber or the MSISDN of an IMS subscriber before it. The
	// peer finds its record by it. Older nodes ignore it.
	PreviousKey string `json:"previous_key,omitempty"`
}

type PayloadOAMDel struct {
	ID interface{} `json:"id"` // int or string depending on resource
}

// ── Publisher interface ───────────────────────────────────────────────────────

// Publisher is implemented by *Manager. Inject a NoopPublisher when GeoRed is
// disabled so callers never need nil checks.
type Publisher interface {
	Publish(e Event)
}

// NoopPublisher silently discards all events. Used when geored.enabled = false.
type NoopPublisher struct{}

func (NoopPublisher) Publish(Event) {}

// TypedPublisher exposes convenience publish methods for every event type.
// *Manager implements this interface. Inject NoopTypedPublisher when GeoRed is
// disabled so callers never need nil checks.
type TypedPublisher interface {
	PublishSQNUpdate(aucID int, sqn int64)
	PublishServingMME(p PayloadServingMME)
	PublishServingSGSN(p PayloadServingSGSN)
	PublishServingVLR(p PayloadServingVLR)
	PublishServingMSC(p PayloadServingMSC)
	PublishIMSSCSCF(p PayloadIMSSCSCF)
	PublishIMSPCSCF(p PayloadIMSPCSCF)
	PublishGxSessionAdd(p PayloadGxSessionAdd)
	PublishGxSessionDel(sessionID string)
	PublishServingAAA(p PayloadServingAAA)
	PublishPGWIdentityPut(p PayloadPGWIdentity)
	PublishPGWIdentityDel(imsi, apn string)
	PublishOAMPut(evType EventType, record interface{})
	PublishOAMDel(evType EventType, id interface{})
	PublishShRepositoryData(p PayloadShRepositoryData)
	PublishShSubscription(p PayloadShSubscription)
	PublishShSubscriptionsOfAS(p PayloadShSubscriptionsOfAS)
}

// NoopTypedPublisher silently discards all events.
type NoopTypedPublisher struct{}

func (NoopTypedPublisher) PublishSQNUpdate(int, int64)             {}
func (NoopTypedPublisher) PublishServingMME(PayloadServingMME)     {}
func (NoopTypedPublisher) PublishServingSGSN(PayloadServingSGSN)   {}
func (NoopTypedPublisher) PublishServingVLR(PayloadServingVLR)     {}
func (NoopTypedPublisher) PublishServingMSC(PayloadServingMSC)     {}
func (NoopTypedPublisher) PublishIMSSCSCF(PayloadIMSSCSCF)         {}
func (NoopTypedPublisher) PublishIMSPCSCF(PayloadIMSPCSCF)         {}
func (NoopTypedPublisher) PublishGxSessionAdd(PayloadGxSessionAdd) {}
func (NoopTypedPublisher) PublishGxSessionDel(string)              {}
func (NoopTypedPublisher) PublishOAMPut(EventType, interface{})    {}
func (NoopTypedPublisher) PublishOAMDel(EventType, interface{})    {}

func (NoopTypedPublisher) PublishServingAAA(PayloadServingAAA)      {}
func (NoopTypedPublisher) PublishPGWIdentityPut(PayloadPGWIdentity) {}
func (NoopTypedPublisher) PublishPGWIdentityDel(string, string)     {}

func (NoopTypedPublisher) PublishShRepositoryData(PayloadShRepositoryData)       {}
func (NoopTypedPublisher) PublishShSubscription(PayloadShSubscription)           {}
func (NoopTypedPublisher) PublishShSubscriptionsOfAS(PayloadShSubscriptionsOfAS) {}

// ── helpers ───────────────────────────────────────────────────────────────────

// newEvent builds an Event with the current timestamp and JSON-encodes payload.
func newEvent(t EventType, payload interface{}) Event {
	raw, _ := json.Marshal(payload)
	return Event{
		Type:      t,
		Timestamp: time.Now().UTC(),
		Payload:   raw,
	}
}
