package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	HSS       HSSConfig       `yaml:"hss"`
	Database  DatabaseConfig  `yaml:"database"`
	Logging   LoggingConfig   `yaml:"logging"`
	EIR       EIRConfig       `yaml:"eir"`
	Roaming   RoamingConfig   `yaml:"roaming"`
	Geored    GeoredConfig    `yaml:"geored"`
	API       APIConfig       `yaml:"api"`
	GSUP      GSUPConfig      `yaml:"gsup"`
	FiveGC    FiveGCConfig    `yaml:"5gc"`
	UDM       UDMConfig       `yaml:"udm"`
	PCF       PCFConfig       `yaml:"pcf"`
	AUSF      AUSFConfig      `yaml:"-"` // from 5gc.ausf and 5gc.sbi only
	Admission AdmissionConfig `yaml:"admission"`
	Timeouts  TimeoutConfig   `yaml:"timeouts"`
	S6c       S6cConfig       `yaml:"s6c"`
	Sh        ShConfig        `yaml:"sh"`
	PCRF      PCRFConfig      `yaml:"pcrf"`
}

// Sh MSISDN encodings accepted in a UDR User-Identity (ShConfig.MSISDNEncoding).
const (
	// MSISDNEncodingTBCD is the TS 29.329 form: bare TBCD digits.
	MSISDNEncodingTBCD = "tbcd"
	// MSISDNEncodingLegacyPrefixed also accepts the non-standard
	// length | NOA | TBCD form sent by older vectorcore-smsc releases,
	// falling back to bare TBCD when a value is not in that form.
	MSISDNEncodingLegacyPrefixed = "legacy_prefixed"
)

// ShConfig tunes Sh (TS 29.328/29.329) behaviour towards Application Servers.
type ShConfig struct {
	MSISDNEncoding string `yaml:"msisdn_encoding"`
}

// S6cConfig tunes S6c (TS 29.338) behaviour towards SMS-SCs.
//
// AlertRetryInterval enables a periodic sweep that re-sends Alert-Service-
// Centre (ALR) for message-waiting data whose subscriber is SMS-registered on
// an MME but whose alert was never delivered — e.g. the SMS-SC was
// disconnected when the UE attached, or it never answered the ALR. Without the
// sweep such an alert is only retried on the subscriber's next ULR/NOR, and an
// SMS-SC holding the message in WAIT_EVENT never retries it on its own.
// Per record, retries back off exponentially from AlertRetryInterval up to
// AlertRetryMaxInterval. Both are in seconds; AlertRetryInterval 0 disables
// the sweep.
type S6cConfig struct {
	AlertRetryInterval    int `yaml:"alert_retry_interval"`
	AlertRetryMaxInterval int `yaml:"alert_retry_max_interval"`
}

// PCRFConfig is the operator policy of the PCRF.
type PCRFConfig struct {
	// EmergencyAPNs: "The PCRF shall store a configurable list of Emergency
	// APNs that are valid for the operator to which the PCRF belongs to" (TS
	// 29.212 §4.5.15.1). Their rules, QoS and ARP are those of the APN record.
	EmergencyAPNs []string `yaml:"emergency_apns"`
}

// IsEmergencyAPN reports whether apn is in the list. Only the first label is
// compared, without case: Gx sessions are stored without the rest.
func (c PCRFConfig) IsEmergencyAPN(apn string) bool {
	label := func(s string) string {
		s, _, _ = strings.Cut(strings.TrimSpace(s), ".")
		return s
	}
	apn = label(apn)
	for _, e := range c.EmergencyAPNs {
		if apn != "" && strings.EqualFold(label(e), apn) {
			return true
		}
	}
	return false
}

// AdmissionConfig bounds how many Diameter handler executions may run
// concurrently per application family, independent of the shared database
// connection pool size. This prevents a burst of requests on one interface
// (e.g. an S6a AIR/ULR storm from a mass eNB reconnect) from starving the
// pool for other interfaces (e.g. Gx CCR-I) — see internal/diameter/server.go.
type AdmissionConfig struct {
	S6aMaxConcurrent int `yaml:"s6a_max_concurrent"`
	GxMaxConcurrent  int `yaml:"gx_max_concurrent"`
}

// TimeoutConfig sets the per-application-family deadline for the database
// work done inside a Diameter handler (context.WithTimeout). Both default
// to 5s, matching the previously hardcoded value, so behavior is unchanged
// until explicitly tuned. Giving Gx a shorter timeout than S6a lets a CCR-I
// fail fast (so the PGW's own retry logic kicks in promptly) instead of
// queuing for the full duration behind an S6a burst.
type TimeoutConfig struct {
	S6aSeconds int `yaml:"s6a_timeout"`
	GxSeconds  int `yaml:"gx_timeout"`
}

type SBIClientConfig struct {
	Mode                 string        `yaml:"mode"`
	SCPAddress           string        `yaml:"scp_address"`
	ReconnectHoldoffTime time.Duration `yaml:"reconnect_holdoff_time"`
	// TLSCAFile has the CAs (PEM) that sign the certificates of the other NFs.
	// It replaces the CAs of the system, which are used without it.
	TLSCAFile string `yaml:"tls_ca_file"`
	// TLSCertFile and TLSKeyFile are our certificate as a TLS client. They do
	// not turn on TLS for our own server.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
}

type FiveGCSBIConfig struct {
	BindAddress   string          `yaml:"bind_address"`
	BindPort      int             `yaml:"bind_port"`
	TLSCertFile   string          `yaml:"tls_cert_file"`
	TLSKeyFile    string          `yaml:"tls_key_file"`
	OAuth2Enabled bool            `yaml:"oauth2_enabled"`
	OAuth2Bypass  bool            `yaml:"oauth2_bypass"`
	Client        SBIClientConfig `yaml:"client"`
	// NRFPublicKeyFile has the NRF's public key(s) or certificate(s) in PEM,
	// for the signature of access tokens. Needed when tokens are checked.
	NRFPublicKeyFile string `yaml:"nrf_public_key_file"`
	// AdvertiseAddress is the IPv4 address registered with the NRF. Leave
	// empty to use bind_address when concrete, else the route toward the NRF.
	AdvertiseAddress string `yaml:"advertise_address"`
	// FQDN is our host name, registered with the NRF and used in our URIs when
	// our server has TLS. Its certificate must be valid for it.
	FQDN string `yaml:"fqdn"`
	// TLSClientCAFile has the CAs (PEM) of the client certificates that other
	// NFs must show to our server. Empty: none is asked for.
	TLSClientCAFile string `yaml:"tls_client_ca_file"`
}

// NFSelection is what the NRF tells other NFs for the choice between instances
// of the same type. TS 29.510 table 6.1.6.2.2-1: both are optional, 0 to 65535;
// a lower priority is preferred, the capacity is a weight between instances of
// the same priority. nil: not sent.
type NFSelection struct {
	Priority *int `yaml:"priority"`
	Capacity *int `yaml:"capacity"`
}

func (n NFSelection) validate(block string) error {
	for _, v := range []struct {
		key string
		val *int
	}{{"priority", n.Priority}, {"capacity", n.Capacity}} {
		if v.val != nil && (*v.val < 0 || *v.val > 65535) {
			return fmt.Errorf("config: %s.%s is %d, it must be 0 to 65535", block, v.key, *v.val)
		}
	}
	return nil
}

type FiveGCNFConfig struct {
	NFSelection  `yaml:",inline"`
	Enabled      bool   `yaml:"enabled"`
	MCC          string `yaml:"mcc"`
	MNC          string `yaml:"mnc"`
	NRFAddress   string `yaml:"nrf_address"`
	NFInstanceID string `yaml:"nf_instance_id"`
}

type FiveGCUDMConfig struct {
	FiveGCNFConfig `yaml:",inline"`
	// UDRNFInstanceID is the NF instance ID of the UDR, which comes with the
	// UDM but is an NF of its own.
	UDRNFInstanceID    string          `yaml:"udr_nf_instance_id"`
	SUCIDecryptionKeys []HNetKeyConfig `yaml:"suci_decryption_keys"`
}

type FiveGCPCFConfig struct {
	FiveGCNFConfig `yaml:",inline"`
}

// FiveGCAUSFConfig is 5gc.ausf. The lifetime and the maximum number of
// authentication contexts are our choices, not 3GPP values.
type FiveGCAUSFConfig struct {
	FiveGCNFConfig `yaml:",inline"`
	// UDMAddress is the API root of the UDM, e.g. "http://10.0.0.5:7777".
	// Empty uses the UDM in this process, or without one those the NRF knows.
	UDMAddress string `yaml:"udm_address"`
	// AuthContextTTL is how long an unconfirmed authentication is kept.
	AuthContextTTL time.Duration `yaml:"auth_context_ttl"`
	// MaxAuthContexts limits the authentications in progress.
	MaxAuthContexts int `yaml:"max_auth_contexts"`
	// AllowedServingPLMNs lists the PLMNs (MCC then MNC, e.g. "00101") whose
	// serving network name is accepted. Empty: the home PLMN only.
	AllowedServingPLMNs []string `yaml:"allowed_serving_plmns"`
}

type FiveGCConfig struct {
	SBI  FiveGCSBIConfig  `yaml:"sbi"`
	UDM  FiveGCUDMConfig  `yaml:"udm"`
	PCF  FiveGCPCFConfig  `yaml:"pcf"`
	AUSF FiveGCAUSFConfig `yaml:"ausf"`
}

// AUSFConfig is the AUSF's own settings with the shared 5gc.sbi settings.
type AUSFConfig struct {
	FiveGCAUSFConfig
	BindAddress      string
	BindPort         int
	AdvertiseAddress string
	FQDN             string
	TLSCertFile      string
	TLSKeyFile       string
	TLSClientCAFile  string
	OAuth2Enabled    bool
	OAuth2Bypass     bool
	NRFPublicKeyFile string
	SBIClient        SBIClientConfig
	// DiscoverUDM: there is no udm_address and no UDM in this process, so the
	// NRF is asked.
	DiscoverUDM bool
}

// UDMConfig controls the 5G UDR/UDM listener (Nudm SBI interfaces).
// VectorCore acts as both UDM and UDR — it implements the Nudm REST APIs
// that Open5GS AUSF/AMF/SMF call, backed directly by the same PostgreSQL DB.
type UDMConfig struct {
	NFSelection `yaml:",inline"`
	Enabled     bool   `yaml:"enabled"`
	BindAddress string `yaml:"bind_address"`
	BindPort    int    `yaml:"bind_port"`
	// AdvertiseAddress is the IPv4 address registered with the NRF.
	AdvertiseAddress string `yaml:"advertise_address"`
	// MCC and MNC identify the home PLMN for NRF registration.
	// If left empty they are inherited from hss.MCC / hss.MNC at startup.
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
	// NRFAddress is the base URL of the Open5GS NRF, e.g. "http://nrf:7777".
	// Leave empty to skip NRF registration (standalone / dev mode).
	NRFAddress string `yaml:"nrf_address"`
	// NFInstanceID is a stable UUID for this UDM instance.
	// Auto-generated at each start if left blank.
	NFInstanceID string `yaml:"nf_instance_id"`
	// UDRNFInstanceID is the same for the UDR.
	UDRNFInstanceID string `yaml:"udr_nf_instance_id"`
	// FQDN is our host name, registered with the NRF and used in our URIs when
	// our server has TLS. Its certificate must be valid for it.
	FQDN string `yaml:"fqdn"`
	// TLS — leave blank for cleartext HTTP/2 (h2c), used in typical Open5GS lab setups.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	// TLSClientCAFile has the CAs (PEM) of the client certificates that other
	// NFs must show to our server. Empty: none is asked for.
	TLSClientCAFile string `yaml:"tls_client_ca_file"`
	// OAuth2Enabled validates Bearer JWT tokens on inbound requests.
	OAuth2Enabled bool `yaml:"oauth2_enabled"`
	// OAuth2Bypass skips token validation (dev/lab mode only).
	OAuth2Bypass bool            `yaml:"oauth2_bypass"`
	SBIClient    SBIClientConfig `yaml:"sbi_client"`
	// NRFPublicKeyFile has the NRF's public key(s) or certificate(s) in PEM,
	// for the signature of access tokens. Needed when tokens are checked.
	NRFPublicKeyFile string `yaml:"nrf_public_key_file"`
	// SUCIDecryptionKeys holds the Home Network private keys used to decrypt
	// encrypted SUCI (SUCI Protection Scheme Profile A / Profile B per
	// TS 33.501 Annex C). Each entry maps a
	// HomeNetworkPublicKeyIdentifier (1-255) to a PEM key file.
	SUCIDecryptionKeys []HNetKeyConfig `yaml:"suci_decryption_keys"`
	// LegacyHNetKeys keeps backward compatibility with the older config key.
	LegacyHNetKeys []HNetKeyConfig `yaml:"hnet_keys"`
}

// HNetKeyConfig is one entry in the Home Network key list.
type HNetKeyConfig struct {
	// KeyID is the HomeNetworkPublicKeyIdentifier (1–255) set on the SIM.
	KeyID int `yaml:"key_id"`
	// Scheme: 1 = Profile A (X25519/ECIES), 2 = Profile B (P-256/ECIES).
	Scheme int `yaml:"scheme"`
	// KeyFile is the path to the PEM-encoded EC private key file.
	KeyFile string `yaml:"key_file"`
}

// PCFConfig controls the 5G PCF listener (Npcf SBI interfaces).
type PCFConfig struct {
	NFSelection `yaml:",inline"`
	Enabled     bool   `yaml:"enabled"`
	BindAddress string `yaml:"bind_address"`
	BindPort    int    `yaml:"bind_port"`
	// AdvertiseAddress is the IPv4 address registered with the NRF.
	AdvertiseAddress string `yaml:"advertise_address"`
	// MCC and MNC identify the home PLMN for NRF registration.
	// If left empty they are inherited from hss.MCC / hss.MNC at startup.
	MCC             string `yaml:"mcc"`
	MNC             string `yaml:"mnc"`
	NRFAddress      string `yaml:"nrf_address"`
	NFInstanceID    string `yaml:"nf_instance_id"`
	FQDN            string `yaml:"fqdn"`
	TLSCertFile     string `yaml:"tls_cert_file"`
	TLSKeyFile      string `yaml:"tls_key_file"`
	TLSClientCAFile string `yaml:"tls_client_ca_file"`
	OAuth2Enabled   bool   `yaml:"oauth2_enabled"`
	OAuth2Bypass    bool   `yaml:"oauth2_bypass"`
	// NRFPublicKeyFile has the NRF's public key(s) or certificate(s) in PEM,
	// for the signature of access tokens. Needed when tokens are checked.
	NRFPublicKeyFile string          `yaml:"nrf_public_key_file"`
	SBIClient        SBIClientConfig `yaml:"sbi_client"`
}

// GSUPConfig controls the Osmocom GSUP/HLR listener used by OsmoMSC/OsmoSGSN
// for 2G/3G circuit-switched authentication (SGs SMS and CSFB voice).
type GSUPConfig struct {
	Enabled     bool   `yaml:"enabled"`
	BindAddress string `yaml:"bind_address"`
	BindPort    int    `yaml:"bind_port"`
}

type RoamingConfig struct {
	// AllowUndefinedNetworks controls the default behaviour when a subscriber
	// roams to a network that has no entry in the roaming_network table.
	// true  → allow roaming (only deny rules need to be configured)
	// false → deny roaming (allow rules must be configured per network)
	AllowUndefinedNetworks bool `yaml:"allow_undefined_networks"`
}

type HSSConfig struct {
	OriginHost                   string   `yaml:"OriginHost"`
	OriginRealm                  string   `yaml:"OriginRealm"`
	BindAddress                  string   `yaml:"BindAddress"`
	BindPort                     int      `yaml:"BindPort"`
	EnableSCTP                   bool     `yaml:"EnableSCTP"`   // listen on SCTP in addition to TCP
	DiameterDSCP                 int      `yaml:"DiameterDSCP"` // DSCP value for Diameter sockets, 0-63; 0 leaves best-effort/default marking
	DWRInterval                  int      `yaml:"DWRInterval"`
	CancelLocationRequestEnabled bool     `yaml:"CancelLocationRequest_Enabled"`
	AllowedPeers                 []string `yaml:"AllowedPeers"`
	// RoutePeers lists Diameter relay peers (DRAs), by Origin-Host, used for
	// HSS-initiated requests (ALR, CLR, IDR, Gx RAR, ...) whose destination
	// has no tracked connection — e.g. an SMS-SC or PGW behind a DRA that has
	// not sent a request since the HSS restarted. Tried in order. Peers that
	// advertise the Relay Application-Id in CER are used after these without
	// configuration; leave empty when no DRA is deployed.
	RoutePeers []string `yaml:"RoutePeers"`
	// SLhAuthorizedRealms permits additional GMLC Diameter Origin-Realms.
	// OriginRealm is always permitted; an empty list permits no external realm.
	SLhAuthorizedRealms []string `yaml:"SLhAuthorizedRealms"`
	// ShAuthorizedRealms lists the Application Server Origin-Realms allowed
	// on Sh (Sh-Pull, Sh-Update, Sh-Subs-Notif, every Data-Reference).
	// OriginRealm is always allowed; an empty list allows no other realm.
	ShAuthorizedRealms []string `yaml:"ShAuthorizedRealms"`
	MCC                string   `yaml:"MCC"` // e.g. "311"
	MNC                string   `yaml:"MNC"` // e.g. "435"
	// SCSCFPool is the list of S-CSCF URIs the I-CSCF is steered to when it
	// selects an S-CSCF (UAR first registration, LIR for unregistered
	// services): sent as Server-Name entries inside Server-Capabilities
	// (TS 29.228 §6.7), rotated round-robin. Empty: Server-Capabilities
	// with no entries, any S-CSCF may be chosen.
	SCSCFPool []string `yaml:"scscf_pool"`
	// TLS — leave empty to disable. Future: also supported for API.
	TLSCertFile string `yaml:"TLSCertFile"`
	TLSKeyFile  string `yaml:"TLSKeyFile"`
}

type APIConfig struct {
	Enabled     bool   `yaml:"enabled"`
	BindAddress string `yaml:"bind_address"`
	BindPort    int    `yaml:"bind_port"`
	// TLS — leave empty to disable.
	TLSCertFile string `yaml:"tls_cert_file"`
	TLSKeyFile  string `yaml:"tls_key_file"`
	// API key authentication
	AuthEnabled bool     `yaml:"auth_enabled"`
	APIKeys     []string `yaml:"api_keys"`
}

type DatabaseConfig struct {
	Type            string `yaml:"db_type"`
	Host            string `yaml:"server"`
	Port            int    `yaml:"port"`
	Username        string `yaml:"username"`
	Password        string `yaml:"password"`
	Database        string `yaml:"database"`
	MaxOpenConns    int    `yaml:"pool_size"`
	MaxIdleConns    int    `yaml:"pool_idle"`
	ConnMaxLifetime int    `yaml:"pool_recycle"`
	// ConnectTimeout bounds how long establishing a new Postgres connection
	// may take (libpq connect_timeout, seconds) before failing, so a
	// saturated/unreachable database doesn't leave a goroutine blocked
	// indefinitely on connection setup. 0 defaults to 5s in DSN().
	ConnectTimeout int `yaml:"connect_timeout"`
}

func (d DatabaseConfig) DSN() (string, error) {
	switch d.Type {
	case "postgresql", "postgres":
		connectTimeout := d.ConnectTimeout
		if connectTimeout <= 0 {
			connectTimeout = 5
		}
		return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=disable client_encoding=UTF8 connect_timeout=%d",
			d.Host, d.Port, d.Username, d.Password, d.Database, connectTimeout), nil
	case "sqlite":
		// mattn/go-sqlite3 recognizes these as connection-string pragmas.
		// Without them, concurrent access (multiple pool connections against
		// one file) fails immediately with "database is locked" instead of
		// waiting:
		//   - _journal_mode=WAL lets concurrent readers proceed alongside a
		//     writer, instead of blocking on the writer.
		//   - _busy_timeout makes a genuine write/write conflict wait
		//     (up to this many ms) instead of erroring out immediately.
		//   - _txlock=immediate matters for code like
		//     AtomicGetAndIncrementSQN, which reads a row then writes it
		//     back inside one transaction. SQLite's default (deferred)
		//     transaction only acquires the write lock lazily, at the first
		//     write statement — and busy_timeout does not reliably apply to
		//     that lazy upgrade, so the write can still fail instantly even
		//     with busy_timeout set. BEGIN IMMEDIATE takes the write lock
		//     up front, where busy_timeout's wait-and-retry does apply.
		// Skipped if the configured database string already specifies its
		// own pragmas, so an operator's explicit choice isn't silently
		// overridden.
		if strings.Contains(d.Database, "_busy_timeout") || strings.Contains(d.Database, "_journal_mode") || strings.Contains(d.Database, "_txlock") {
			return d.Database, nil
		}
		sep := "?"
		if strings.Contains(d.Database, "?") {
			sep = "&"
		}
		return d.Database + sep + "_busy_timeout=5000&_journal_mode=WAL&_txlock=immediate", nil
	default:
		return "", fmt.Errorf("unsupported db_type %q", d.Type)
	}
}

type LoggingConfig struct {
	Level string `yaml:"level"`
	File  string `yaml:"file"` // path to log file; empty = no file output
}

type EIRConfig struct {
	NoMatchResponse int  `yaml:"no_match_response"`
	IMSIIMEILogging bool `yaml:"imsi_imei_logging"`
	// TACDBEnabled loads the GSMA Type Allocation Code device database into
	// memory at startup and enriches EIR history with device make/model.
	// NOTE: "TAC" here means IMEI Type Allocation Code, not the RAN
	// Tracking Area Code — they share an abbreviation but are unrelated.
	TACDBEnabled bool `yaml:"tac_db_enabled"`
}

type GeoredPeer struct {
	NodeID      string `yaml:"node_id"`
	Address     string `yaml:"address"`
	BearerToken string `yaml:"bearer_token"`
}

type GeoredConfig struct {
	Enabled               bool         `yaml:"enabled"`
	NodeID                string       `yaml:"node_id"`
	ListenPort            int          `yaml:"listen_port"`
	BearerToken           string       `yaml:"bearer_token"`
	TLSCertFile           string       `yaml:"tls_cert_file"`
	TLSKeyFile            string       `yaml:"tls_key_file"`
	SyncOAM               bool         `yaml:"sync_oam"`
	SyncState             bool         `yaml:"sync_state"`
	BatchMaxEvents        int          `yaml:"batch_max_events"`
	BatchMaxAgeMs         int          `yaml:"batch_max_age_ms"`
	QueueSize             int          `yaml:"queue_size"`
	PeriodicSyncIntervalS int          `yaml:"periodic_sync_interval_s"`
	Peers                 []GeoredPeer `yaml:"peers"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	cfg := &Config{
		HSS:       HSSConfig{BindAddress: "0.0.0.0", BindPort: 3868, DWRInterval: 30},
		Database:  DatabaseConfig{Port: 5432, MaxOpenConns: 30, MaxIdleConns: 10, ConnMaxLifetime: 300},
		Logging:   LoggingConfig{Level: "info"},
		EIR:       EIRConfig{NoMatchResponse: 2, IMSIIMEILogging: true, TACDBEnabled: true},
		Roaming:   RoamingConfig{AllowUndefinedNetworks: true},
		API:       APIConfig{Enabled: true, BindAddress: "0.0.0.0", BindPort: 8080},
		GSUP:      GSUPConfig{Enabled: false, BindAddress: "::", BindPort: 4222},
		UDM:       UDMConfig{Enabled: false, BindAddress: "::", BindPort: 7777, SBIClient: SBIClientConfig{Mode: "direct", ReconnectHoldoffTime: 2 * time.Second}},
		PCF:       PCFConfig{Enabled: false, BindAddress: "::", BindPort: 7778, SBIClient: SBIClientConfig{Mode: "direct", ReconnectHoldoffTime: 2 * time.Second}},
		Admission: AdmissionConfig{S6aMaxConcurrent: 15, GxMaxConcurrent: 8},
		Timeouts:  TimeoutConfig{S6aSeconds: 5, GxSeconds: 5},
		S6c:       S6cConfig{AlertRetryInterval: 300, AlertRetryMaxInterval: 3600},
		Sh:        ShConfig{MSISDNEncoding: MSISDNEncodingTBCD},
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse: %w", err)
	}
	if err := checkLegacyWithAUSF(cfg); err != nil {
		return nil, err
	}
	normalizeFiveGC(cfg)
	for _, nf := range []struct {
		block string
		sel   NFSelection
	}{{"udm", cfg.UDM.NFSelection}, {"pcf", cfg.PCF.NFSelection}, {"ausf", cfg.AUSF.NFSelection}} {
		if err := nf.sel.validate(nf.block); err != nil {
			return nil, err
		}
	}
	if err := validateFQDN(cfg.UDM.FQDN, cfg.PCF.FQDN, cfg.FiveGC.SBI.FQDN); err != nil {
		return nil, err
	}
	if err := validateAUSF(&cfg.AUSF, cfg.UDM.Enabled); err != nil {
		return nil, err
	}
	if err := validateClientCerts(cfg); err != nil {
		return nil, err
	}
	if cfg.HSS.OriginHost == "" {
		return nil, fmt.Errorf("config: hss.OriginHost is required")
	}
	if cfg.HSS.OriginRealm == "" {
		return nil, fmt.Errorf("config: hss.OriginRealm is required")
	}
	if cfg.HSS.DiameterDSCP < 0 || cfg.HSS.DiameterDSCP > 63 {
		return nil, fmt.Errorf("config: hss.DiameterDSCP must be between 0 and 63")
	}
	if cfg.S6c.AlertRetryInterval < 0 || cfg.S6c.AlertRetryMaxInterval < 0 {
		return nil, fmt.Errorf("config: s6c.alert_retry_interval and s6c.alert_retry_max_interval must not be negative")
	}
	if cfg.S6c.AlertRetryMaxInterval < cfg.S6c.AlertRetryInterval {
		cfg.S6c.AlertRetryMaxInterval = cfg.S6c.AlertRetryInterval
	}
	switch cfg.Sh.MSISDNEncoding {
	case MSISDNEncodingTBCD, MSISDNEncodingLegacyPrefixed:
	case "":
		cfg.Sh.MSISDNEncoding = MSISDNEncodingTBCD
	default:
		return nil, fmt.Errorf("config: sh.msisdn_encoding must be %q or %q, got %q", MSISDNEncodingTBCD, MSISDNEncodingLegacyPrefixed, cfg.Sh.MSISDNEncoding)
	}
	if cfg.Database.Type == "" {
		return nil, fmt.Errorf("config: database.db_type is required")
	}
	return cfg, nil
}

func normalizeFiveGC(cfg *Config) {
	if len(cfg.UDM.SUCIDecryptionKeys) == 0 && len(cfg.UDM.LegacyHNetKeys) > 0 {
		cfg.UDM.SUCIDecryptionKeys = cfg.UDM.LegacyHNetKeys
	}

	if !fiveGCConfigured(cfg.FiveGC) {
		return
	}

	if cfg.FiveGC.SBI.BindAddress == "" {
		cfg.FiveGC.SBI.BindAddress = "::"
	}
	if cfg.FiveGC.SBI.BindPort == 0 {
		cfg.FiveGC.SBI.BindPort = 7777
	}
	if cfg.FiveGC.SBI.Client.Mode == "" {
		cfg.FiveGC.SBI.Client.Mode = "direct"
	}
	if cfg.FiveGC.SBI.Client.ReconnectHoldoffTime <= 0 {
		cfg.FiveGC.SBI.Client.ReconnectHoldoffTime = 2 * time.Second
	}
	if cfg.UDM.SBIClient.ReconnectHoldoffTime <= 0 {
		cfg.UDM.SBIClient.ReconnectHoldoffTime = 2 * time.Second
	}
	if cfg.PCF.SBIClient.ReconnectHoldoffTime <= 0 {
		cfg.PCF.SBIClient.ReconnectHoldoffTime = 2 * time.Second
	}

	cfg.UDM.Enabled = cfg.FiveGC.UDM.Enabled
	cfg.UDM.MCC = cfg.FiveGC.UDM.MCC
	cfg.UDM.MNC = cfg.FiveGC.UDM.MNC
	cfg.UDM.NRFAddress = cfg.FiveGC.UDM.NRFAddress
	cfg.UDM.NFInstanceID = cfg.FiveGC.UDM.NFInstanceID
	cfg.UDM.UDRNFInstanceID = cfg.FiveGC.UDM.UDRNFInstanceID
	cfg.UDM.NFSelection = cfg.FiveGC.UDM.NFSelection
	cfg.UDM.SUCIDecryptionKeys = cfg.FiveGC.UDM.SUCIDecryptionKeys

	cfg.PCF.Enabled = cfg.FiveGC.PCF.Enabled
	cfg.PCF.MCC = cfg.FiveGC.PCF.MCC
	cfg.PCF.MNC = cfg.FiveGC.PCF.MNC
	cfg.PCF.NRFAddress = cfg.FiveGC.PCF.NRFAddress
	cfg.PCF.NFInstanceID = cfg.FiveGC.PCF.NFInstanceID
	cfg.PCF.NFSelection = cfg.FiveGC.PCF.NFSelection

	if cfg.FiveGC.SBI.BindAddress != "" {
		cfg.UDM.BindAddress = cfg.FiveGC.SBI.BindAddress
		cfg.PCF.BindAddress = cfg.FiveGC.SBI.BindAddress
	}
	if cfg.FiveGC.SBI.AdvertiseAddress != "" {
		cfg.UDM.AdvertiseAddress = cfg.FiveGC.SBI.AdvertiseAddress
		cfg.PCF.AdvertiseAddress = cfg.FiveGC.SBI.AdvertiseAddress
	}
	if cfg.FiveGC.SBI.BindPort != 0 {
		cfg.UDM.BindPort = cfg.FiveGC.SBI.BindPort
		cfg.PCF.BindPort = cfg.FiveGC.SBI.BindPort
	}
	cfg.UDM.TLSClientCAFile = cfg.FiveGC.SBI.TLSClientCAFile
	cfg.PCF.TLSClientCAFile = cfg.FiveGC.SBI.TLSClientCAFile
	cfg.UDM.FQDN = cfg.FiveGC.SBI.FQDN
	cfg.PCF.FQDN = cfg.FiveGC.SBI.FQDN
	cfg.UDM.TLSCertFile = cfg.FiveGC.SBI.TLSCertFile
	cfg.UDM.TLSKeyFile = cfg.FiveGC.SBI.TLSKeyFile
	cfg.UDM.OAuth2Enabled = cfg.FiveGC.SBI.OAuth2Enabled
	cfg.UDM.OAuth2Bypass = cfg.FiveGC.SBI.OAuth2Bypass
	cfg.UDM.NRFPublicKeyFile = cfg.FiveGC.SBI.NRFPublicKeyFile
	cfg.UDM.SBIClient = cfg.FiveGC.SBI.Client

	cfg.PCF.TLSCertFile = cfg.FiveGC.SBI.TLSCertFile
	cfg.PCF.TLSKeyFile = cfg.FiveGC.SBI.TLSKeyFile
	cfg.PCF.OAuth2Enabled = cfg.FiveGC.SBI.OAuth2Enabled
	cfg.PCF.OAuth2Bypass = cfg.FiveGC.SBI.OAuth2Bypass
	cfg.PCF.NRFPublicKeyFile = cfg.FiveGC.SBI.NRFPublicKeyFile
	cfg.PCF.SBIClient = cfg.FiveGC.SBI.Client

	cfg.AUSF = AUSFConfig{
		FiveGCAUSFConfig: cfg.FiveGC.AUSF,
		BindAddress:      cfg.FiveGC.SBI.BindAddress,
		BindPort:         cfg.FiveGC.SBI.BindPort,
		AdvertiseAddress: cfg.FiveGC.SBI.AdvertiseAddress,
		FQDN:             cfg.FiveGC.SBI.FQDN,
		TLSCertFile:      cfg.FiveGC.SBI.TLSCertFile,
		TLSKeyFile:       cfg.FiveGC.SBI.TLSKeyFile,
		TLSClientCAFile:  cfg.FiveGC.SBI.TLSClientCAFile,
		OAuth2Enabled:    cfg.FiveGC.SBI.OAuth2Enabled,
		OAuth2Bypass:     cfg.FiveGC.SBI.OAuth2Bypass,
		NRFPublicKeyFile: cfg.FiveGC.SBI.NRFPublicKeyFile,
		SBIClient:        cfg.FiveGC.SBI.Client,
	}
}

// checkLegacyWithAUSF refuses an enabled AUSF together with a UDM or PCF that
// is only enabled in the older top-level udm: / pcf: blocks. normalizeFiveGC
// replaces those blocks once 5gc: is in use, so the UDM or PCF would be
// turned off without a word.
func checkLegacyWithAUSF(cfg *Config) error {
	if !cfg.FiveGC.AUSF.Enabled {
		return nil
	}
	if cfg.UDM.Enabled && !cfg.FiveGC.UDM.Enabled {
		return fmt.Errorf("config: 5gc.ausf cannot be used with the top-level udm: block; move the UDM settings to 5gc.udm and 5gc.sbi")
	}
	if cfg.PCF.Enabled && !cfg.FiveGC.PCF.Enabled {
		return fmt.Errorf("config: 5gc.ausf cannot be used with the top-level pcf: block; move the PCF settings to 5gc.pcf and 5gc.sbi")
	}
	return nil
}

// fqdnPattern is that of Fqdn in the OpenAPI file of TS 29.571.
var fqdnPattern = regexp.MustCompile(`^([0-9A-Za-z]([-0-9A-Za-z]{0,61}[0-9A-Za-z])?\.)+[A-Za-z]{2,63}\.?$`)

func validateFQDN(names ...string) error {
	for _, n := range names {
		if n != "" && (len(n) > 253 || !fqdnPattern.MatchString(n)) {
			return fmt.Errorf("config: 5gc.sbi.fqdn: %q is not a full host name such as hss.example.org", n)
		}
	}
	return nil
}

// validateClientCerts checks what a server that wants client certificates needs:
// TLS, and a certificate for our own AUSF if it uses the UDM behind it.
func validateClientCerts(cfg *Config) error {
	for _, n := range []struct {
		enabled           bool
		ca, cert, keyFile string
	}{
		{cfg.UDM.Enabled, cfg.UDM.TLSClientCAFile, cfg.UDM.TLSCertFile, cfg.UDM.TLSKeyFile},
		{cfg.PCF.Enabled, cfg.PCF.TLSClientCAFile, cfg.PCF.TLSCertFile, cfg.PCF.TLSKeyFile},
		{cfg.AUSF.Enabled, cfg.AUSF.TLSClientCAFile, cfg.AUSF.TLSCertFile, cfg.AUSF.TLSKeyFile},
	} {
		if n.enabled && n.ca != "" && (n.cert == "" || n.keyFile == "") {
			return fmt.Errorf("config: 5gc.sbi.tls_client_ca_file needs tls_cert_file and tls_key_file: without TLS no certificate can be asked for")
		}
	}
	a := &cfg.AUSF
	if a.Enabled && cfg.UDM.Enabled && a.TLSClientCAFile != "" && a.SBIClient.TLSCertFile == "" && a.usesOwnListener() {
		return fmt.Errorf("config: 5gc.sbi.tls_client_ca_file needs 5gc.sbi.client.tls_cert_file and tls_key_file: our AUSF has to show a certificate to our UDM too")
	}
	return nil
}

// usesOwnListener reports whether the AUSF itself connects to the server of this
// process for udm_address. Through an SCP it is the SCP that connects.
func (a *AUSFConfig) usesOwnListener() bool {
	u, err := url.Parse(a.UDMAddress)
	if err != nil || u.Scheme != "https" || strings.EqualFold(strings.TrimSpace(a.SBIClient.Mode), "scp") {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if port != strconv.Itoa(a.BindPort) {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	return host != "" && (strings.EqualFold(host, strings.TrimSuffix(a.FQDN, ".")) || host == a.AdvertiseAddress || host == a.BindAddress)
}

func validateAUSF(cfg *AUSFConfig, udmEnabled bool) error {
	if !cfg.Enabled {
		return nil
	}
	if cfg.AuthContextTTL == 0 {
		cfg.AuthContextTTL = 30 * time.Second
	}
	if cfg.MaxAuthContexts == 0 {
		cfg.MaxAuthContexts = 10000
	}
	if cfg.AuthContextTTL < 0 || cfg.MaxAuthContexts < 0 {
		return fmt.Errorf("config: 5gc.ausf.auth_context_ttl and max_auth_contexts must not be negative")
	}
	if cfg.OAuth2Enabled && !cfg.OAuth2Bypass && cfg.NRFAddress == "" {
		return fmt.Errorf("config: 5gc.ausf.nrf_address is required with 5gc.sbi.oauth2_enabled and without oauth2_bypass: the NRF gives the access tokens for the UDM")
	}
	for _, p := range cfg.AllowedServingPLMNs {
		if (len(p) != 5 && len(p) != 6) || strings.Trim(p, "0123456789") != "" {
			return fmt.Errorf("config: 5gc.ausf.allowed_serving_plmns: %q is not an MCC and MNC of 5 or 6 digits", p)
		}
	}
	cfg.UDMAddress = strings.TrimRight(strings.TrimSpace(cfg.UDMAddress), "/")
	if cfg.UDMAddress == "" {
		if !udmEnabled {
			if cfg.NRFAddress == "" {
				return fmt.Errorf("config: 5gc.ausf needs a UDM: enable 5gc.udm, or set 5gc.ausf.udm_address, or 5gc.ausf.nrf_address to find one")
			}
			cfg.DiscoverUDM = true
			return nil
		}
		if cfg.TLSCertFile != "" {
			return fmt.Errorf("config: 5gc.ausf.udm_address is required with TLS, and the UDM's certificate must be valid for it")
		}
		return nil
	}
	u, err := url.Parse(cfg.UDMAddress)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("config: 5gc.ausf.udm_address %q is not an API root such as http://10.0.0.5:7777", cfg.UDMAddress)
	}
	return nil
}

func fiveGCConfigured(cfg FiveGCConfig) bool {
	// Only an enabled AUSF counts, so that a disabled one changes nothing.
	return cfg.UDM.Enabled || cfg.PCF.Enabled || cfg.AUSF.Enabled ||
		cfg.SBI.BindAddress != "" || cfg.SBI.BindPort != 0 ||
		cfg.UDM.NRFAddress != "" || cfg.PCF.NRFAddress != "" ||
		cfg.UDM.NFInstanceID != "" || cfg.PCF.NFInstanceID != "" ||
		len(cfg.UDM.SUCIDecryptionKeys) > 0
}
