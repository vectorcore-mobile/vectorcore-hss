package s6a

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func (h *Handlers) ulr(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
	var ulr ULR
	if err := msg.Unmarshal(&ulr); err != nil {
		h.log.Error("s6a: ULR unmarshal failed", zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, "", h.originHost, h.originRealm, diam.UnableToComply), err
	}

	imsi := string(ulr.UserName)
	ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
	defer cancel()

	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err == repository.ErrNotFound {
		h.log.Warn("s6a: ULR unknown IMSI", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUserUnknown), err
	}
	if err != nil {
		// TS 29.272 §5.2.1.1.3: DIAMETER_ERROR_USER_UNKNOWN only when "there is
		// not any type of subscription for the IMSI". A failed lookup is not
		// that: RFC 6733 §7.1.5 DIAMETER_UNABLE_TO_COMPLY, "rejected for
		// unspecified reasons", in Result-Code (tables 5.2.1.1.1/2: base codes
		// "as defined in the Diameter base protocol").
		h.log.Error("s6a: ULR subscriber lookup failed", zap.String("imsi", imsi), zap.Error(err))
		return avputil.ConstructBaseFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
	}
	if sub.Enabled != nil && !*sub.Enabled {
		h.log.Warn("s6a: ULR subscriber disabled", zap.String("imsi", imsi))
		return avputil.ConstructFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUnknownEPSSubscription), nil
	}

	if err := h.checkRoaming(ctx, sub, []byte(ulr.VisitedPLMNID)); err != nil {
		h.log.Warn("s6a: ULR roaming denied", zap.String("imsi", imsi), zap.Error(err))
		return avputil.ConstructFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorRoamingNotAllowed), nil
	}

	origHost := string(ulr.OriginHost)
	origRealm := string(ulr.OriginRealm)
	peer := origHost + ";" + h.originHost
	ts := time.Now().UTC()
	smsRegReq, smsRegReqPresent := findSMSRegisterRequest(msg)
	mmeNumberForMTSMS, mmeNumberPresent := findMMENumberForMTSMS(msg)
	smsOnlyInd := (uint32(ulr.ULRFlags) & ULRFlagSMSOnlyIndication) != 0
	smsSupported := supportsSMSInMME(msg) || smsRegReqPresent || smsOnlyInd
	smsRequested := mmeNumberPresent && (smsRegReqPresent || smsOnlyInd)
	smsAccepted := (uint32(ulr.ULRFlags)&ULRFlagS6aIndicator) != 0 && smsSupported && smsRequested

	if ulr.RATType == ratTypeGERAN || ulr.RATType == ratTypeUTRAN {
		// GERAN/UTRAN attach: update the serving SGSN instead of the MME.
		_ = h.store.UpdateServingSGSN(ctx, imsi, &repository.ServingSGSNUpdate{
			ServingSGSN: &origHost, Timestamp: &ts,
		})
		h.pub.PublishServingSGSN(geored.PayloadServingSGSN{IMSI: imsi, ServingSGSN: &origHost, Timestamp: &ts})
	} else {
		// If CLR is enabled and the subscriber is already attached to a *different* MME,
		// notify the old MME before updating the record.
		if h.clrEnabled && sub.ServingMME != nil && *sub.ServingMME != origHost {
			oldMME := *sub.ServingMME
			oldRealm := ""
			if sub.ServingMMERealm != nil {
				oldRealm = *sub.ServingMMERealm
			}
			if oldConn, ok := h.peers.GetConn(oldMME); ok {
				go h.SendCLR(oldConn, imsi, oldMME, oldRealm)
			} else {
				h.log.Warn("s6a: CLR skipped — old MME not connected",
					zap.String("imsi", imsi), zap.String("old_mme", oldMME))
			}
		}

		// TS 23.380 §5.4.2.3: "If the MME/SGSN supports this mechanism, it
		// shall indicate support of this feature to the HSS in S6a/S6d ULR.
		// If support is indicated, this information shall be stored by HSS
		// per MME/SGSN." Set on every ULR from the MME.
		pcscfRestoration := supportsPCSCFRestoration(msg)
		mmeUpdate := &repository.ServingMMEUpdate{
			ServingMME: &origHost, Realm: &origRealm, Peer: &peer, Timestamp: &ts,
			MMEPCSCFRestoration: &pcscfRestoration,
		}
		if smsAccepted {
			smsAcceptedVal := true
			mmeUpdate.MMERegisteredForSMS = &smsAcceptedVal
			mmeUpdate.MMENumberForMTSMS = &mmeNumberForMTSMS
			mmeUpdate.SMSRegistrationTimestamp = &ts
			if smsRegReqPresent {
				req := int(smsRegReq)
				mmeUpdate.SMSRegisterRequest = &req
			}
		} else if sub.MMERegisteredForSMS != nil || sub.MMENumberForMTSMS != nil || sub.SMSRegisterRequest != nil || sub.SMSRegistrationTimestamp != nil {
			smsAcceptedVal := false
			mmeUpdate.MMERegisteredForSMS = &smsAcceptedVal
			mmeUpdate.MMENumberForMTSMS = nil
			mmeUpdate.SMSRegisterRequest = nil
			mmeUpdate.SMSRegistrationTimestamp = nil
		}
		uliBytes := []byte(ulr.UserLocationInfo)
		h.log.Debug("s6a: ULR ULI", zap.String("imsi", imsi),
			zap.Int("uli_len", len(uliBytes)),
			zap.Binary("uli_raw", uliBytes))
		if uli, ok := parseULI(uliBytes); ok {
			locTs := time.Now().UTC()
			mmeUpdate.MCC = &uli.MCC
			mmeUpdate.MNC = &uli.MNC
			mmeUpdate.TAC = &uli.TAC
			mmeUpdate.ENodeBID = &uli.ENodeBID
			mmeUpdate.CellID = &uli.CellID
			mmeUpdate.ECI = &uli.ECI
			mmeUpdate.LocationTimestamp = &locTs
			h.log.Debug("s6a: ULR location",
				zap.String("imsi", imsi),
				zap.String("mcc", uli.MCC),
				zap.String("mnc", uli.MNC),
				zap.String("tac", uli.TAC),
				zap.String("enodeb_id", uli.ENodeBID),
				zap.String("cell_id", uli.CellID),
			)
		} else if sub.ServingMME == nil && sub.ServingMMETimestamp != nil {
			// TS 29.272 §5.2.1.1.3: "The HSS shall reset the "UE purged in
			// MME" flag and delete any stored last known MME location
			// information of the (no longer) purged UE". A purged UE has the
			// time of the purge and no MME.
			mmeUpdate.ClearLocation = true
		}
		if err := h.store.UpdateServingMME(ctx, imsi, mmeUpdate); err != nil {
			h.log.Error("s6a: ULR update serving MME failed",
				zap.String("imsi", imsi),
				zap.Error(err))
			return avputil.ConstructBaseFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, diam.UnableToComply), err
		}
		h.pub.PublishServingMME(geored.PayloadServingMME{
			IMSI:                imsi,
			ServingMME:          mmeUpdate.ServingMME,
			ServingMMERealm:     mmeUpdate.Realm,
			ServingMMEPeer:      mmeUpdate.Peer,
			Timestamp:           mmeUpdate.Timestamp,
			MMEPCSCFRestoration: mmeUpdate.MMEPCSCFRestoration,
			MCC:                 mmeUpdate.MCC,
			MNC:                 mmeUpdate.MNC,
			TAC:                 mmeUpdate.TAC,
			ENodeBID:            mmeUpdate.ENodeBID,
			CellID:              mmeUpdate.CellID,
			ECI:                 mmeUpdate.ECI,
			LocationTimestamp:   mmeUpdate.LocationTimestamp,
			LocationCleared:     mmeUpdate.ClearLocation,

			MMENumberForMTSMS:        mmeUpdate.MMENumberForMTSMS,
			MMERegisteredForSMS:      mmeUpdate.MMERegisteredForSMS,
			SMSRegisterRequest:       mmeUpdate.SMSRegisterRequest,
			SMSRegistrationTimestamp: mmeUpdate.SMSRegistrationTimestamp,
		})
	}

	sd, err := h.buildSubscriptionData(ctx, sub)
	if err != nil {
		return avputil.ConstructFailureAnswer(msg, ulr.SessionID, h.originHost, h.originRealm, avputil.DiameterErrorUnknownEPSSubscription), err
	}

	h.log.Info("s6a: ULR success", zap.String("imsi", imsi))

	// Notify S6c layer so any pending Message Waiting Data triggers ALSC.
	if h.onRegister != nil {
		go h.onRegister(imsi)
	}

	ulaFlags := ULAFlagSeparationIndication
	if smsAccepted {
		ulaFlags |= ULAFlagMMERegisteredForSMS
	}

	h.log.Info("s6a: ULR SMS registration",
		zap.String("imsi", imsi),
		zap.Bool("supported", smsSupported),
		zap.Bool("requested", smsRequested),
		zap.Bool("accepted", smsAccepted),
		zap.Bool("sms_only_indication", smsOnlyInd),
		zap.Bool("mme_number_present", mmeNumberPresent),
	)

	return buildULA(msg, ulr.SessionID, h.originHost, h.originRealm, sd, ulaFlags), nil
}

func (h *Handlers) buildSubscriptionData(ctx context.Context, sub *models.Subscriber) (*SubscriptionData, error) {
	sd := &SubscriptionData{
		SubscriberStatus:              int32(sub.SubscriberStatus),
		OperatorDeterminedBarring:     sub.OperatorDeterminedBarring,
		NetworkAccessMode:             int32(sub.NAM),
		AccessRestrictionData:         ardValue(sub.AccessRestrictionData),
		SubscribedPeriodicRAUTAUTimer: uint32(sub.SubscribedRAUTAUTimer),
		IMSVoiceOverPSSessions:        -1, // omit unless ims_subscriber record exists
		AMBR: AMBR{
			MaxRequestedBandwidthDL: uint32(sub.UEAMBRDown),
			MaxRequestedBandwidthUL: uint32(sub.UEAMBRUp),
		},
	}
	if sub.MSISDN != nil {
		if b, err := encodeMSISDN(*sub.MSISDN); err == nil {
			sd.MSISDN = datatype.OctetString(b)
		}
	}

	// IMS-Voice-Over-PS-Sessions-Support (AVP 1291): set SUPPORTED when an
	// ims_subscriber record exists for this IMSI, NOT_SUPPORTED otherwise.
	_, err := h.store.GetIMSSubscriberByIMSI(ctx, sub.IMSI)
	if err == nil {
		sd.IMSVoiceOverPSSessions = 1 // SUPPORTED
	} else {
		sd.IMSVoiceOverPSSessions = 0 // NOT_SUPPORTED
	}

	ordered := subscriberAPNOrder(sub)

	// Parse APN IDs up front and batch-fetch both APN records and
	// subscriber-routing (static IP) records in two queries total, instead
	// of two queries per APN — this used to be an N+1 (2N+3 round trips for
	// a subscriber with N APNs) that showed up as sustained DB load during
	// bursts of concurrent ULRs (e.g. a mass eNB/MME reconnect).
	apnIDs := make([]int, 0, len(ordered))
	for _, idStr := range ordered {
		if apnID, err := strconv.Atoi(strings.TrimSpace(idStr)); err == nil {
			apnIDs = append(apnIDs, apnID)
		}
	}
	apnsByID := make(map[int]models.APN, len(apnIDs))
	if apns, err := h.store.GetAPNsByIDs(ctx, apnIDs); err == nil {
		for _, a := range apns {
			apnsByID[a.APNID] = a
		}
	}
	routingByAPNID := make(map[int]models.SubscriberRouting, len(apnIDs))
	if routings, err := h.store.GetSubscriberRoutingsBySubscriberAndAPNs(ctx, sub.SubscriberID, apnIDs); err == nil {
		for _, r := range routings {
			routingByAPNID[r.APNID] = r
		}
	}

	// Dynamically allocated PGW per APN (SWx PGW_UPDATE / S6a NOR), one
	// query for all APNs. A lookup failure only drops the PGW identity: the
	// MME then selects a PGW itself, as before.
	var pgwByAPN map[string]*APNPGWIdentity
	if ids, err := h.store.ListPGWIdentitiesBySubscriber(ctx, sub.SubscriberID); err != nil {
		h.log.Warn("s6a: PGW identity lookup failed", zap.String("imsi", sub.IMSI), zap.Error(err))
	} else {
		pgwByAPN = avputil.PGWIdentitiesByAPN(ids)
	}

	// ContextIdentifier in APN-Configuration-Profile must point to the default
	// APN's ContextIdentifier (3GPP TS 29.272 §7.3.34). The default APN is
	// always first in ordered, so its ContextIdentifier will be 1.
	profile := APNConfigurationProfile{ContextIdentifier: 1, AllAPNConfigurationsIncludedIndicator: 0}
	for i, idStr := range ordered {
		apnID, err := strconv.Atoi(strings.TrimSpace(idStr))
		if err != nil {
			continue
		}
		a, ok := apnsByID[apnID]
		if !ok {
			continue
		}
		apnCfg := APNConfiguration{
			ContextIdentifier: uint32(i + 1),
			ServiceSelection:  a.APN,
			PDNType:           int32(a.IPVersion),
			EPSSubscribedQoSProfile: EPSSubscribedQoSProfile{
				QoSClassIdentifier: int32(a.QCI),
				AllocationRetentionPriority: AllocationRetentionPriority{
					PriorityLevel:           uint32(a.ARPPriority),
					PreemptionCapability:    boolToPreemption(a.ARPPreemptionCapability, false),
					PreemptionVulnerability: boolToPreemption(a.ARPPreemptionVulnerability, true),
				},
			},
			AMBR: AMBR{
				MaxRequestedBandwidthDL: uint32(a.APNAMBRDown),
				MaxRequestedBandwidthUL: uint32(a.APNAMBRUp),
			},
			TGPPChargingCharacteristics: a.ChargingCharacteristics,
		}

		// Static per-subscriber/APN IP assignment (subscriber_routing table).
		// When present it is emitted as Served-Party-IP-Address inside this
		// APN-Configuration; absence leaves the APN on dynamic allocation.
		if r, ok := routingByAPNID[apnID]; ok && r.IPAddress != nil {
			if ip := strings.TrimSpace(*r.IPAddress); ip != "" {
				apnCfg.ServedPartyIPAddress = ip
			}
		}

		applyCIoTConfig(&apnCfg, &a)
		apnCfg.PGW = pgwByAPN[models.PGWIdentityAPNKey(a.APN)]

		profile.APNConfiguration = append(profile.APNConfiguration, apnCfg)
	}
	sd.APNConfigurationProfile = profile
	return sd, nil
}

func buildULA(req *diam.Message, sessionID datatype.UTF8String, originHost, originRealm string, sd *SubscriptionData, ulaFlags uint32) *diam.Message {
	ans := avputil.ConstructSuccessAnswer(req, sessionID, originHost, originRealm, AppIDS6a)
	ans.NewAVP(avp.ULAFlags, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(ulaFlags))
	appendSubscriptionDataAVPs(ans, sd)
	return ans
}

func findSMSRegisterRequest(msg *diam.Message) (int32, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpSMSRegisterRequest || a.VendorID != Vendor3GPP {
			continue
		}
		switch v := a.Data.(type) {
		case datatype.Enumerated:
			return int32(v), true
		case datatype.Unsigned32:
			return int32(v), true
		default:
			return 0, false
		}
	}
	return 0, false
}

func findMMENumberForMTSMS(msg *diam.Message) (string, bool) {
	for _, a := range msg.AVP {
		if a.Code != avpMMENumberForMTSMS || a.VendorID != Vendor3GPP {
			continue
		}
		if v, ok := a.Data.(datatype.OctetString); ok {
			return decodeTBCDString([]byte(v)), true
		}
		return "", false
	}
	return "", false
}

// supportsPCSCFRestoration reports whether the ULR's Supported-Features
// list 2 has bit 16, P-CSCF Restoration (TS 29.272 table 7.3.10/2).
func supportsPCSCFRestoration(msg *diam.Message) bool {
	return featureListBits(msg, FeatureListIDSMSInMME)&FeatureBitPCSCFRestoration != 0
}

// featureListBits returns the Feature-List of every 3GPP Supported-Features
// AVP in msg with this Feature-List-ID, OR-ed together.
func featureListBits(msg *diam.Message, id uint32) uint32 {
	var bits uint32
	for _, a := range msg.AVP {
		if a.Code != avp.SupportedFeatures || a.VendorID != Vendor3GPP {
			continue
		}
		grouped, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		var gotID, list uint32
		var haveID bool
		for _, child := range grouped.AVP {
			var v uint32
			switch d := child.Data.(type) {
			case datatype.Unsigned32:
				v = uint32(d)
			case datatype.Enumerated:
				v = uint32(d)
			default:
				continue
			}
			switch child.Code {
			case avp.FeatureListID:
				gotID, haveID = v, true
			case avp.FeatureList:
				list = v
			}
		}
		if haveID && gotID == id {
			bits |= list
		}
	}
	return bits
}

func supportsSMSInMME(msg *diam.Message) bool {
	for _, a := range msg.AVP {
		if a.Code != avp.SupportedFeatures || a.VendorID != Vendor3GPP {
			continue
		}
		grouped, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		var featureListID uint32
		var featureList uint32
		var haveID bool
		var haveList bool
		for _, child := range grouped.AVP {
			switch child.Code {
			case avp.FeatureListID:
				switch v := child.Data.(type) {
				case datatype.Unsigned32:
					featureListID = uint32(v)
					haveID = true
				case datatype.Enumerated:
					featureListID = uint32(v)
					haveID = true
				}
			case avp.FeatureList:
				switch v := child.Data.(type) {
				case datatype.Unsigned32:
					featureList = uint32(v)
					haveList = true
				case datatype.Enumerated:
					featureList = uint32(v)
					haveList = true
				}
			}
		}
		if haveID && haveList && featureListID == FeatureListIDSMSInMME && (featureList&FeatureBitSMSInMME) != 0 {
			return true
		}
	}
	return false
}

func encodeMSISDN(msisdn string) ([]byte, error) {
	msisdn = strings.TrimPrefix(msisdn, "msisdn-")
	if len(msisdn)%2 != 0 {
		msisdn += "F"
	}
	result := make([]byte, len(msisdn)/2)
	for i := 0; i < len(msisdn); i += 2 {
		lo := digitToNibble(msisdn[i])
		hi := digitToNibble(msisdn[i+1])
		result[i/2] = (hi << 4) | lo
	}
	return result, nil
}

func digitToNibble(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c == 'F' || c == 'f':
		return 0xF
	default:
		return 0
	}
}

func decodeTBCDString(b []byte) string {
	if len(b) < 1 {
		return ""
	}
	digits := make([]byte, 0, len(b)*2)
	for _, octet := range b {
		lo := octet & 0x0F
		hi := (octet >> 4) & 0x0F
		digits = append(digits, nibbleToDigit(lo), nibbleToDigit(hi))
	}
	for len(digits) > 0 && digits[len(digits)-1] == 'F' {
		digits = digits[:len(digits)-1]
	}
	return string(digits)
}

func nibbleToDigit(n byte) byte {
	if n <= 9 {
		return '0' + n
	}
	return 'F'
}

// ardValue returns the Access-Restriction-Data bitmask to include in Subscription-Data.
// When unset (nil) we send 0 -- all RATs allowed (backward-compatible default).
func ardValue(v *uint32) uint32 {
	if v != nil {
		return *v
	}
	return 0
}

func boolToPreemption(b *bool, def bool) int32 {
	v := def
	if b != nil {
		v = *b
	}
	if v {
		return 0
	}
	return 1
}

// applyCIoTConfig copies APN-level CIoT/NIDD subscription fields from the
// stored *models.APN into apnCfg, following the presence rules in TS 29.272
// §7.3.204-209/§7.3.222: nothing is populated unless CIoTEnabled is set, so a
// CIoT-disabled APN behaves as an ordinary EPS APN. Preferred-Data-Mode
// applies independently of Non-IP PDN (spec NOTE 3 under §7.3.209); SCEF-ID/
// Realm/RDS only apply when Non-IP PDN is enabled with the SCEF-based
// delivery mechanism.
func applyCIoTConfig(apnCfg *APNConfiguration, a *models.APN) {
	if a.CIoTEnabled == nil || !*a.CIoTEnabled {
		return
	}
	if a.NonIPPDN != nil && *a.NonIPPDN {
		apnCfg.NonIPPDN = true
		if a.NIDDMechanism != nil {
			apnCfg.NIDDMechanism = int32(*a.NIDDMechanism)
		}
		if apnCfg.NIDDMechanism == models.NIDDMechanismSCEFBased {
			if a.NIDDScefID != nil {
				apnCfg.SCEFID = *a.NIDDScefID
			}
			if a.NIDDScefRealm != nil {
				apnCfg.SCEFRealm = *a.NIDDScefRealm
			}
		}
		if a.NIDDRDS != nil {
			apnCfg.RDSSet = true
			apnCfg.RDSIndicator = int32(*a.NIDDRDS)
		}
	}
	if a.NIDDPreferredDataMode != nil {
		apnCfg.PreferredDataMode = uint32(*a.NIDDPreferredDataMode)
	}
}

// subscriberAPNOrder returns the subscriber's APN ids as sent in
// APN-Configuration-Profile: default APN first, then apn_list in order. The
// Context-Identifier of each APN-Configuration is its 1-based position here,
// which is how a NOR's Context-Identifier is mapped back to an APN.
func subscriberAPNOrder(sub *models.Subscriber) []string {
	defaultStr := strconv.Itoa(sub.DefaultAPN)
	ordered := []string{defaultStr}
	for _, id := range strings.Split(sub.APNList, ",") {
		id = strings.TrimSpace(id)
		if id != defaultStr && id != "" {
			ordered = append(ordered, id)
		}
	}
	return ordered
}
