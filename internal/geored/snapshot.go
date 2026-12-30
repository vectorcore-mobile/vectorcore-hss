package geored

// snapshot.go -- Full dynamic-state dump used for peer resync on reconnect.
// Only dynamic state is included (SQN, serving state, IMS registrations, Gx
// sessions). Static provisioned data (subscriber, AUC, APN definitions) is
// assumed to be identical on all nodes — operators write to all nodes via the
// OAM channel.

import (
	"context"
	"encoding/json"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// Snapshot is the wire format for a full dynamic-state dump.
type Snapshot struct {
	GeneratedAt  time.Time            `json:"generated_at"`
	SQNs         []SnapshotSQN        `json:"sqns"`
	ServingMMEs  []PayloadServingMME  `json:"serving_mmes"`
	ServingSGSNs []PayloadServingSGSN `json:"serving_sgsns"`
	ServingVLRs  []PayloadServingVLR  `json:"serving_vlrs"`
	ServingMSCs  []PayloadServingMSC  `json:"serving_mscs"`
	IMSSCSCFs    []PayloadIMSSCSCF    `json:"ims_scscfs"`
	IMSPCSCFs    []PayloadIMSPCSCF    `json:"ims_pcscfs"`
	GxSessions   []SnapshotGxSession  `json:"gx_sessions"`
	// Non-3GPP / handover state. Absent in snapshots from older nodes.
	ServingAAAs   []PayloadServingAAA  `json:"serving_aaas,omitempty"`
	PGWIdentities []PayloadPGWIdentity `json:"pgw_identities,omitempty"`
	// Sh repository data and subscriptions. Absent in snapshots from older
	// nodes.
	ShRepositoryData []PayloadShRepositoryData `json:"sh_repository_data,omitempty"`
	ShSubscriptions  []PayloadShSubscription   `json:"sh_subscriptions,omitempty"`
	// Cleared: absent in snapshots from older nodes, ignored by them.
	Cleared SnapshotCleared `json:"cleared"`
}

// SnapshotCleared holds the entries that were cleared (purge, deregistration):
// no name, and the time they were cleared, for a peer that missed the event.
// They are apart from the lists of Snapshot because older nodes apply those
// without comparing timestamps, and would lose current registrations.
type SnapshotCleared struct {
	ServingMMEs []PayloadServingMME `json:"serving_mmes,omitempty"`
	ServingVLRs []PayloadServingVLR `json:"serving_vlrs,omitempty"`
	ServingMSCs []PayloadServingMSC `json:"serving_mscs,omitempty"`
	ServingAAAs []PayloadServingAAA `json:"serving_aaas,omitempty"`
	IMSSCSCFs   []PayloadIMSSCSCF   `json:"ims_scscfs,omitempty"`
}

type SnapshotSQN struct {
	AUCID int   `json:"auc_id"`
	SQN   int64 `json:"sqn"`
}

// SnapshotGxSession is a stored Gx session, as in the gx_session_add event.
type SnapshotGxSession = PayloadGxSessionAdd

// BuildSnapshot queries the local DB and assembles a full Snapshot.
func BuildSnapshot(ctx context.Context, store repository.Repository) (*Snapshot, error) {
	snap := &Snapshot{GeneratedAt: time.Now().UTC()}

	// SQNs — iterate all AUC records via a raw DB query exposed by the store.
	aucs, err := store.ListAllAUC(ctx)
	if err == nil {
		for _, a := range aucs {
			snap.SQNs = append(snap.SQNs, SnapshotSQN{AUCID: a.AUCID, SQN: a.SQN})
		}
	}

	// Serving MME / SGSN / VLR — iterate all subscribers.
	subs, err := store.ListAllSubscribers(ctx)
	imsiByID := make(map[int]string, len(subs))
	if err == nil {
		for _, s := range subs {
			imsiByID[s.SubscriberID] = s.IMSI
			addCleared(&snap.Cleared, &s)
			if s.ServingAAA != nil {
				snap.ServingAAAs = append(snap.ServingAAAs, PayloadServingAAA{
					IMSI:            s.IMSI,
					ServingAAA:      s.ServingAAA,
					ServingAAARealm: s.ServingAAARealm,
					Timestamp:       ptrTime(s.ServingAAATimestamp),
				})
			}
			if s.ServingMME != nil {
				ts := ptrTime(s.ServingMMETimestamp)
				snap.ServingMMEs = append(snap.ServingMMEs, PayloadServingMME{
					IMSI:                s.IMSI,
					ServingMME:          s.ServingMME,
					ServingMMERealm:     s.ServingMMERealm,
					ServingMMEPeer:      s.ServingMMEPeer,
					Timestamp:           ts,
					MCC:                 s.LastSeenMCC,
					MNC:                 s.LastSeenMNC,
					TAC:                 s.LastSeenTAC,
					ENodeBID:            s.LastSeenENodeBID,
					CellID:              s.LastSeenCellID,
					ECI:                 s.LastSeenECI,
					LocationTimestamp:   s.LastLocationUpdateTimestamp,
					LocationCleared:     s.LastSeenMCC == nil,
					MMEPCSCFRestoration: s.MMEPCSCFRestoration,

					MMENumberForMTSMS:        s.MMENumberForMTSMS,
					MMERegisteredForSMS:      s.MMERegisteredForSMS,
					SMSRegisterRequest:       s.SMSRegisterRequest,
					SMSRegistrationTimestamp: s.SMSRegistrationTimestamp,
				})
			}
			if s.ServingSGSN != nil {
				snap.ServingSGSNs = append(snap.ServingSGSNs, PayloadServingSGSN{
					IMSI:        s.IMSI,
					ServingSGSN: s.ServingSGSN,
					Timestamp:   ptrTime(s.ServingSGSNTimestamp),
				})
			}
			if s.ServingVLR != nil {
				snap.ServingVLRs = append(snap.ServingVLRs, PayloadServingVLR{
					IMSI:       s.IMSI,
					ServingVLR: s.ServingVLR,
					Timestamp:  ptrTime(s.ServingVLRTimestamp),
				})
			}
			if s.ServingMSC != nil {
				snap.ServingMSCs = append(snap.ServingMSCs, PayloadServingMSC{
					IMSI:       s.IMSI,
					ServingMSC: s.ServingMSC,
					Timestamp:  ptrTime(s.ServingMSCTimestamp),
				})
			}
		}
	}

	// PDN GW identities, keyed by IMSI for the peer.
	if ids, err := store.ListAllPGWIdentities(ctx); err == nil {
		for _, p := range ids {
			if imsi, ok := imsiByID[p.SubscriberID]; ok {
				snap.PGWIdentities = append(snap.PGWIdentities, pgwIdentityPayload(imsi, &p))
			}
		}
	}

	// IMS SCSCF / PCSCF — iterate all IMS subscribers.
	imsSubs, err := store.ListAllIMSSubscribers(ctx)
	if err == nil {
		for _, s := range imsSubs {
			if s.SCSCF != nil {
				ts := ptrTime(s.SCSCFTimestamp)
				snap.IMSSCSCFs = append(snap.IMSSCSCFs, PayloadIMSSCSCF{
					MSISDN:      s.MSISDN,
					SCSCF:       s.SCSCF,
					Realm:       s.SCSCFRealm,
					Peer:        s.SCSCFPeer,
					Timestamp:   ts,
					RegState:    s.SCSCFRegState,
					PrivateID:   s.SCSCFPrivateID,
					AuthPending: s.SCSCFAuthPending,

					ReassignPending: s.SCSCFReassignPending,
					RestorationInfo: restorationOf(s.SCSCFRestorationInfo),
				})
			}
			if s.SCSCF == nil && s.SCSCFTimestamp != nil {
				// TS 29.228 §6.1.2.1: "set the registration state of the
				// Public User Identity to Not Registered and clear the S-CSCF
				// name and any S-CSCF Restoration Information".
				snap.Cleared.IMSSCSCFs = append(snap.Cleared.IMSSCSCFs, PayloadIMSSCSCF{
					MSISDN:          s.MSISDN,
					Timestamp:       s.SCSCFTimestamp,
					RegState:        s.SCSCFRegState,
					AuthPending:     s.SCSCFAuthPending,
					ReassignPending: s.SCSCFReassignPending,
					RestorationInfo: restorationOf(s.SCSCFRestorationInfo),
				})
			}
			if s.PCSCF != nil {
				ts := ptrTime(s.PCSCFTimestamp)
				snap.IMSPCSCFs = append(snap.IMSPCSCFs, PayloadIMSPCSCF{
					MSISDN:    s.MSISDN,
					PCSCF:     s.PCSCF,
					Realm:     s.PCSCFRealm,
					Peer:      s.PCSCFPeer,
					Timestamp: ts,
				})
			}
		}
	}

	// Active Gx sessions.
	sessions, err := store.ListAllServingAPN(ctx)
	if err == nil {
		for _, s := range sessions {
			snap.GxSessions = append(snap.GxSessions, SnapshotGxSession{
				PCRFSessionID:   s.PCRFSessionID,
				NoSubscriber:    s.NoSubscriber,
				IMSI:            s.IMSI,
				MSISDN:          s.MSISDN,
				APNID:           s.APNID,
				APNName:         s.APNName,
				PGWIP:           s.PGWIP,
				UEIP:            s.UEIP,
				PCEFRestoration: s.PCEFRestoration,
				PGWPeer:         s.PGWPeer,
				PGWRealm:        s.PGWRealm,
				UEIPv6Prefix:    s.UEIPv6Prefix,
				IPVersion:       s.IPVersion,
				Timestamp:       s.Timestamp,
				AccessInfo:      s.AccessInfo,
			})
		}
	}

	addShSnapshot(ctx, store, imsSubs, snap)

	return snap, nil
}

// addCleared adds the serving nodes of s that were cleared. One that never was
// set has no timestamp. Nothing clears a serving SGSN or a P-CSCF.
func addCleared(c *SnapshotCleared, s *models.Subscriber) {
	if s.ServingMME == nil && s.ServingMMETimestamp != nil {
		// The last known location is kept after a purge (TS 29.272
		// §5.2.1.3.3).
		c.ServingMMEs = append(c.ServingMMEs, PayloadServingMME{IMSI: s.IMSI, Timestamp: s.ServingMMETimestamp,
			MMERegisteredForSMS: s.MMERegisteredForSMS,
			MCC:                 s.LastSeenMCC, MNC: s.LastSeenMNC, TAC: s.LastSeenTAC,
			ENodeBID: s.LastSeenENodeBID, CellID: s.LastSeenCellID, ECI: s.LastSeenECI,
			LocationTimestamp: s.LastLocationUpdateTimestamp, LocationCleared: s.LastSeenMCC == nil})
	}
	if s.ServingVLR == nil && s.ServingVLRTimestamp != nil {
		c.ServingVLRs = append(c.ServingVLRs, PayloadServingVLR{IMSI: s.IMSI, Timestamp: s.ServingVLRTimestamp})
	}
	if s.ServingMSC == nil && s.ServingMSCTimestamp != nil {
		c.ServingMSCs = append(c.ServingMSCs, PayloadServingMSC{IMSI: s.IMSI, Timestamp: s.ServingMSCTimestamp})
	}
	if s.ServingAAA == nil && s.ServingAAATimestamp != nil {
		c.ServingAAAs = append(c.ServingAAAs, PayloadServingAAA{IMSI: s.IMSI, Timestamp: s.ServingAAATimestamp})
	}
}

// applyCleared clears the stored entries that are older than the peer's
// cleared ones. Store-only: the node that cleared them did the signalling.
func applyCleared(ctx context.Context, store repository.Repository, c *SnapshotCleared) {
	for _, e := range c.ServingMMEs {
		applyServingMME(ctx, store, e, repository.ReplaceIfOlder)
	}
	for _, e := range c.ServingVLRs {
		applyServingVLR(ctx, store, e, repository.ReplaceIfOlder)
	}
	for _, e := range c.ServingMSCs {
		applyServingMSC(ctx, store, e, repository.ReplaceIfOlder)
	}
	for _, e := range c.ServingAAAs {
		applyServingAAA(ctx, store, e, repository.ReplaceIfOlder)
	}
	for _, e := range c.IMSSCSCFs {
		applyIMSSCSCF(ctx, store, e, repository.ReplaceIfOlder)
	}
}

// ── apply helpers (also used by applySnapshot in manager.go) ─────────────────
//
// The serving node and S-CSCF/P-CSCF helpers take the rule that decides
// whether the peer's entry may replace the stored one: ReplaceUnlessNewer for
// events, ReplaceIfOlder for snapshots.

func applyServingMME(ctx context.Context, store repository.Repository, p PayloadServingMME, rule repository.StoredTimestampRule) {
	_ = store.UpdateServingMME(ctx, p.IMSI, &repository.ServingMMEUpdate{
		Rule:                rule,
		ServingMME:          p.ServingMME,
		Realm:               p.ServingMMERealm,
		Peer:                p.ServingMMEPeer,
		Timestamp:           p.Timestamp,
		MCC:                 p.MCC,
		MNC:                 p.MNC,
		TAC:                 p.TAC,
		ENodeBID:            p.ENodeBID,
		CellID:              p.CellID,
		ECI:                 p.ECI,
		LocationTimestamp:   p.LocationTimestamp,
		ClearLocation:       p.LocationCleared,
		MMEPCSCFRestoration: p.MMEPCSCFRestoration,

		MMENumberForMTSMS:        p.MMENumberForMTSMS,
		MMERegisteredForSMS:      p.MMERegisteredForSMS,
		SMSRegisterRequest:       p.SMSRegisterRequest,
		SMSRegistrationTimestamp: p.SMSRegistrationTimestamp,
	})
}

func applyServingSGSN(ctx context.Context, store repository.Repository, p PayloadServingSGSN, rule repository.StoredTimestampRule) {
	_ = store.UpdateServingSGSN(ctx, p.IMSI, &repository.ServingSGSNUpdate{
		Rule:        rule,
		ServingSGSN: p.ServingSGSN,
		Timestamp:   p.Timestamp,
	})
}

func applyServingVLR(ctx context.Context, store repository.Repository, p PayloadServingVLR, rule repository.StoredTimestampRule) {
	_ = store.UpdateServingVLR(ctx, p.IMSI, &repository.ServingVLRUpdate{
		Rule:       rule,
		ServingVLR: p.ServingVLR,
		Timestamp:  p.Timestamp,
	})
}

func applyServingMSC(ctx context.Context, store repository.Repository, p PayloadServingMSC, rule repository.StoredTimestampRule) {
	_ = store.UpdateServingMSC(ctx, p.IMSI, &repository.ServingMSCUpdate{
		Rule:       rule,
		ServingMSC: p.ServingMSC,
		Timestamp:  p.Timestamp,
	})
}

func applyIMSSCSCF(ctx context.Context, store repository.Repository, p PayloadIMSSCSCF, rule repository.StoredTimestampRule) {
	_ = store.UpdateIMSSCSCF(ctx, p.MSISDN, &repository.IMSSCSCFUpdate{
		Rule:        rule,
		SCSCF:       p.SCSCF,
		Realm:       p.Realm,
		Peer:        p.Peer,
		Timestamp:   p.Timestamp,
		RegState:    p.RegState,
		PrivateID:   p.PrivateID,
		AuthPending: p.AuthPending,

		ReassignPending: p.ReassignPending,
		RestorationInfo: p.RestorationInfo,
	})
}

// restorationOf is the snapshot value of stored S-CSCF Restoration
// Information: always set, so that a peer clears what this node does not hold.
func restorationOf(b []byte) *[]byte {
	if b == nil {
		b = []byte{}
	}
	return &b
}

// gxSessionStore stores a Gx session of a peer. The PostgreSQL / SQLite store
// implements it.
type gxSessionStore interface {
	ApplyServingAPN(ctx context.Context, record *models.ServingAPN, rule repository.StoredTimestampRule) error
}

// applyGxSessionAdd stores a peer's Gx session. A snapshot also holds this
// node's own sessions, as the peer got them: rule keeps the row stored here
// unless the peer's is newer.
func applyGxSessionAdd(ctx context.Context, store repository.Repository, p PayloadGxSessionAdd, rule repository.StoredTimestampRule) {
	st, ok := store.(gxSessionStore)
	if !ok {
		return
	}
	subscriberID := 0
	if !p.NoSubscriber {
		sub, err := store.GetSubscriberByIMSI(ctx, p.IMSI)
		if err != nil {
			return
		}
		subscriberID = sub.SubscriberID
	}
	rec := &models.ServingAPN{
		SubscriberID:        subscriberID,
		PCRFSessionID:       &p.PCRFSessionID,
		IPVersion:           p.IPVersion,
		UEIP:                p.UEIP,
		UEIPv6Prefix:        p.UEIPv6Prefix,
		ServingPGW:          p.PGWIP,
		ServingPGWTimestamp: p.Timestamp,
		ServingPGWRealm:     p.PGWRealm,
		ServingPGWPeer:      p.PGWPeer,
		PCEFRestoration:     p.PCEFRestoration,
		AccessInfo:          p.AccessInfo,
	}
	if p.APNID != nil {
		rec.APNID = *p.APNID
	}
	if p.APNName != nil {
		rec.APNName = *p.APNName
	}
	if p.Timestamp != nil {
		rec.LastModified = p.Timestamp.UTC().Format(time.RFC3339)
	}
	_ = st.ApplyServingAPN(ctx, rec, rule)
}

func applyIMSPCSCF(ctx context.Context, store repository.Repository, p PayloadIMSPCSCF, rule repository.StoredTimestampRule) {
	_ = store.UpdateIMSPCSCF(ctx, p.MSISDN, &repository.IMSPCSCFUpdate{
		Rule:      rule,
		PCSCF:     p.PCSCF,
		Realm:     p.Realm,
		Peer:      p.Peer,
		Timestamp: p.Timestamp,
	})
}

// oamRekeyStore changes the key of a stored record. The PostgreSQL / SQLite
// store implements it. No record with the previous key is not an error.
type oamRekeyStore interface {
	RenameSubscriber(ctx context.Context, previousIMSI, imsi string) error
	RenameIMSSubscriber(ctx context.Context, previousMSISDN, msisdn string) error
}

// applyOAMRekey gives the record that this node has under the previous key the
// new one, so that the Upsert finds it. It keeps its ID, and with that its
// state and what refers to it, as on the node of the change.
func applyOAMRekey(ctx context.Context, store repository.Repository, evType EventType, p PayloadOAMPut) error {
	st, ok := store.(oamRekeyStore)
	if !ok || p.PreviousKey == "" {
		return nil
	}
	switch evType {
	case EventSubscriberPut:
		var rec models.Subscriber
		if err := unmarshalInto(p.Record, &rec); err != nil {
			return err
		}
		return st.RenameSubscriber(ctx, p.PreviousKey, rec.IMSI)
	case EventIMSSubPut:
		var rec models.IMSSubscriber
		if err := unmarshalInto(p.Record, &rec); err != nil {
			return err
		}
		return st.RenameIMSSubscriber(ctx, p.PreviousKey, rec.MSISDN)
	}
	return nil
}

func applyOAMRecord(ctx context.Context, store repository.Repository, evType EventType, raw []byte) error {
	switch evType {
	case EventSubscriberPut:
		var rec models.Subscriber
		if err := unmarshalInto(raw, &rec); err != nil {
			return err
		}
		return store.UpsertSubscriber(ctx, &rec)
	case EventSubscriberDel:
		var p PayloadOAMDel
		if err := unmarshalInto(raw, &p); err != nil {
			return err
		}
		if imsi, ok := p.ID.(string); ok {
			return store.DeleteSubscriberByIMSI(ctx, imsi)
		}
	case EventAUCPut:
		var rec models.AUC
		if err := unmarshalInto(raw, &rec); err != nil {
			return err
		}
		return store.UpsertAUC(ctx, &rec)
	case EventAUCDel:
		var p PayloadOAMDel
		if err := unmarshalInto(raw, &p); err != nil {
			return err
		}
		if id, ok := toInt(p.ID); ok {
			return store.DeleteAUCByID(ctx, id)
		}
	case EventAPNPut:
		var rec models.APN
		if err := unmarshalInto(raw, &rec); err != nil {
			return err
		}
		return store.UpsertAPN(ctx, &rec)
	case EventAPNDel:
		var p PayloadOAMDel
		if err := unmarshalInto(raw, &p); err != nil {
			return err
		}
		if id, ok := toInt(p.ID); ok {
			return store.DeleteAPNByID(ctx, id)
		}
	case EventIMSSubPut:
		var rec models.IMSSubscriber
		if err := unmarshalInto(raw, &rec); err != nil {
			return err
		}
		return store.UpsertIMSSubscriber(ctx, &rec)
	case EventIMSSubDel:
		var p PayloadOAMDel
		if err := unmarshalInto(raw, &p); err != nil {
			return err
		}
		if msisdn, ok := p.ID.(string); ok {
			return store.DeleteIMSSubscriberByMSISDN(ctx, msisdn)
		}
	case EventEIRPut:
		var rec models.EIR
		if err := unmarshalInto(raw, &rec); err != nil {
			return err
		}
		return store.UpsertEIR(ctx, &rec)
	case EventEIRDel:
		var p PayloadOAMDel
		if err := unmarshalInto(raw, &p); err != nil {
			return err
		}
		if id, ok := toInt(p.ID); ok {
			return store.DeleteEIRByID(ctx, id)
		}
	}
	return nil
}

// ── Non-3GPP / handover state ─────────────────────────────────────────────────

// PGWIdentityPayload converts a stored identity for replication.
func PGWIdentityPayload(imsi string, p *models.PGWIdentity) PayloadPGWIdentity {
	return pgwIdentityPayload(imsi, p)
}

func pgwIdentityPayload(imsi string, p *models.PGWIdentity) PayloadPGWIdentity {
	return PayloadPGWIdentity{
		IMSI:              imsi,
		APN:               p.APN,
		ContextIdentifier: p.ContextIdentifier,
		MIPHomeAgentHost:  p.MIPHomeAgentHost,
		MIPHomeAgentRealm: p.MIPHomeAgentRealm,
		MIPHomeAgentIPv4:  p.MIPHomeAgentIPv4,
		MIPHomeAgentIPv6:  p.MIPHomeAgentIPv6,
		VisitedNetworkID:  p.VisitedNetworkID,
		Source:            p.Source,
		UpdatedAt:         p.UpdatedAt,
	}
}

// applyServingAAA stores (or clears) the serving AAA received from a peer.
// Store-only: no SWx/S6a signalling is triggered on this node.
func applyServingAAA(ctx context.Context, store repository.Repository, p PayloadServingAAA, rule repository.StoredTimestampRule) {
	_ = store.UpdateServingAAA(ctx, p.IMSI, &repository.ServingAAAUpdate{
		Rule:       rule,
		ServingAAA: p.ServingAAA,
		Realm:      p.ServingAAARealm,
		Timestamp:  p.Timestamp,
	})
}

// applyPGWIdentityPut stores a PGW identity received from a peer under the
// local subscriber_id, keeping the origin's updated_at. Store-only: the
// node that received the SAR/NOR already sent the IDR/PPR.
func applyPGWIdentityPut(ctx context.Context, store repository.Repository, p PayloadPGWIdentity) {
	sub, err := store.GetSubscriberByIMSI(ctx, p.IMSI)
	if err != nil {
		return
	}
	_ = store.UpsertPGWIdentity(ctx, &models.PGWIdentity{
		SubscriberID:      sub.SubscriberID,
		APN:               p.APN,
		ContextIdentifier: p.ContextIdentifier,
		MIPHomeAgentHost:  p.MIPHomeAgentHost,
		MIPHomeAgentRealm: p.MIPHomeAgentRealm,
		MIPHomeAgentIPv4:  p.MIPHomeAgentIPv4,
		MIPHomeAgentIPv6:  p.MIPHomeAgentIPv6,
		VisitedNetworkID:  p.VisitedNetworkID,
		Source:            p.Source,
		UpdatedAt:         p.UpdatedAt,
	})
}

func applyPGWIdentityDel(ctx context.Context, store repository.Repository, p PayloadPGWIdentityDel) {
	sub, err := store.GetSubscriberByIMSI(ctx, p.IMSI)
	if err != nil {
		return
	}
	_ = store.DeletePGWIdentity(ctx, sub.SubscriberID, p.APN)
}

// applySnapshotNon3GPP applies serving AAA and PGW identities from a peer's
// snapshot. Newer timestamp wins, so a resync never overwrites fresher local
// state. PGW identities missing from the peer are not deleted here (their
// deletions travel as events only); a cleared AAA is in Snapshot.Cleared.
func applySnapshotNon3GPP(ctx context.Context, store repository.Repository, snap *Snapshot) {
	for _, e := range snap.ServingAAAs {
		applyServingAAA(ctx, store, e, repository.ReplaceIfOlder)
	}
	for _, e := range snap.PGWIdentities {
		sub, err := store.GetSubscriberByIMSI(ctx, e.IMSI)
		if err != nil {
			continue
		}
		if local, err := store.GetPGWIdentity(ctx, sub.SubscriberID, e.APN); err == nil && !e.UpdatedAt.After(local.UpdatedAt) {
			continue
		}
		applyPGWIdentityPut(ctx, store, e)
	}
}

func ptrTime(t interface{}) *time.Time {
	// Handle both *time.Time and string types that GORM may return.
	if v, ok := t.(*time.Time); ok {
		return v
	}
	return nil
}

func toInt(v interface{}) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), true
	case int:
		return x, true
	}
	return 0, false
}

func unmarshalInto(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}
