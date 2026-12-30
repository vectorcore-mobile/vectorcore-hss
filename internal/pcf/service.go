package pcf

// service.go -- the service information of an N5 app session (TS 29.514
// medComponents) and the QoS authorized for it (TS 29.513 §7.3.3).

import (
	"fmt"
	"slices"
	"sort"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// mediaService is a media component that gets a PCC rule.
type mediaService struct {
	number int
	qos    policy.IMSMediaQoS
	flows  []mediaFlow
}

// mediaFlow is one media subcomponent, with its own maximum authorized data
// rate in bit/s.
type mediaFlow struct {
	key     string
	filters []flow
	dl, ul  uint64
	rtcp    bool
	status  string // FlowStatus, TS 29.514 §5.6.3.12; never REMOVED
}

const (
	statusEnabled  = "ENABLED"
	statusUplink   = "ENABLED-UPLINK"
	statusDownlink = "ENABLED-DOWNLINK"
	statusDisabled = "DISABLED"
	statusRemoved  = "REMOVED"
)

// flowStatus is the gate of a subcomponent: its own fStatus, else the media
// component's (TS 29.514 §5.6.2.7), else ENABLED, the default of N7 (TS
// 29.512 table 5.6.2.10-1). RTCP "shall be enabled in both directions
// irrespective of the value of the "fStatus" attribute of the corresponding
// media component" (§4.2.2.3, §4.2.3.3), unless it is removed.
func flowStatus(rtcp bool, own, component string) string {
	status := own
	if status == "" {
		status = component
	}
	switch status {
	case statusRemoved:
		return status
	case statusUplink, statusDownlink, statusDisabled:
		if !rtcp {
			return status
		}
	}
	return statusEnabled
}

// bothEnabled is the status that enables what a or b enables.
func bothEnabled(a, b string) string {
	switch {
	case a == b || b == statusDisabled:
		return a
	case a == statusDisabled:
		return b
	}
	return statusEnabled // one of them ENABLED, or uplink and downlink
}

// newMediaServices reads medComponents. Signalling, and media types without a
// QoS of their own, get no rule and are left out.
func newMediaServices(comps map[string]*mediaComponent) (map[string]*mediaService, error) {
	out := make(map[string]*mediaService)
	numbers := map[int]bool{}
	for key, mc := range comps {
		if mc == nil {
			continue
		}
		mt := n5IMSMediaType(mc.MedType)
		subKeys := make([]string, 0, len(mc.MedSubComps))
		usages := make([]policy.IMSFlowUsage, 0, len(mc.MedSubComps))
		for k, sc := range mc.MedSubComps {
			if sc == nil {
				continue
			}
			subKeys = append(subKeys, k)
			usages = append(usages, n5FlowUsage(sc.FlowUsage))
		}
		if policy.IsIMSSignalling(mt, usages) {
			continue
		}
		q, ok := policy.IMSMediaQoSFor(mt)
		if !ok {
			continue
		}
		sort.Strings(subKeys)

		var rates [4]*uint64 // marBwDl, marBwUl, rrBw, rsBw
		for i, b := range []string{mc.MarBwDl, mc.MarBwUl, mc.RrBw, mc.RsBw} {
			v, err := bitRate(b)
			if err != nil {
				return nil, fmt.Errorf("medComponents.%s: %w", key, err)
			}
			rates[i] = v
		}
		m := &mediaService{number: mc.MedCompN, qos: q}
		for _, k := range subKeys {
			sc := mc.MedSubComps[k]
			rtcp := n5FlowUsage(sc.FlowUsage) == policy.IMSFlowUsageRTCP
			f := mediaFlow{key: k, rtcp: rtcp, status: flowStatus(rtcp, sc.FStatus, mc.FStatus)}
			if f.status == statusRemoved {
				// §5.6.3.12: the filters "shall be removed", and the flows
				// "shall not be taken into account when deriving the
				// authorized QoS".
				continue
			}
			for _, fd := range sc.FDescs {
				filter, err := n5FlowToPCC(fd)
				if err != nil {
					return nil, fmt.Errorf("medComponents.%s.medSubComps.%s: %w", key, k, err)
				}
				f.filters = append(f.filters, filter)
			}
			for i, b := range []string{sc.MarBwDl, sc.MarBwUl} {
				own, err := bitRate(b)
				if err != nil {
					return nil, fmt.Errorf("medComponents.%s.medSubComps.%s: %w", key, k, err)
				}
				v := flowRate(rtcp, own, rates[i], rates[2], rates[3], uint64(q.DefaultBW))
				if i == 0 {
					f.dl = v
				} else {
					f.ul = v
				}
			}
			if len(f.filters) > 0 {
				m.flows = append(m.flows, f)
			}
		}
		if len(m.flows) == 0 {
			continue
		}
		if numbers[m.number] {
			return nil, fmt.Errorf("duplicate medCompN %d", m.number)
		}
		numbers[m.number] = true
		out[key] = m
	}
	return out, nil
}

// bitRate parses a BitRate (TS 29.571); nil when it is absent.
func bitRate(s string) (*uint64, error) {
	if s == "" {
		return nil, nil
	}
	v, err := sbi.ParseBitRate(s)
	return &v, err
}

// flowRate is the Maximum Authorized Data Rate of a subcomponent in one
// direction, TS 29.513 table 7.3.3-1. own is its marBw, component the media
// component's, which "applies separately to each media subcomponent except
// for ... RTCP" and only where the subcomponent has none (TS 29.514
// §5.6.2.7). An RTCP flow without its own marBw gets rsBw plus rrBw when both
// are present, else 5% of the component's marBw or the one that is present,
// whichever is higher.
//
// Operator policy: operatorBW where the AF gives no marBw. A marBw of 0 counts
// as absent: Kamailio sends "0 Kbps" when the SDP has no bandwidth.
//
// DEVIATION(DEV-021): the table gives 0 to a direction without a flow
// description; the Open5GS SMF takes a rate of 0 as its maximum rate.
func flowRate(rtcp bool, own, component, rr, rs *uint64, operatorBW uint64) uint64 {
	if own != nil && *own > 0 {
		return *own
	}
	media := operatorBW
	if component != nil && *component > 0 {
		media = *component
	}
	if !rtcp {
		return media
	}
	if rr != nil && rs != nil {
		return *rr + *rs
	}
	rate := media / 20
	for _, v := range []*uint64{rr, rs} {
		if v != nil {
			rate = max(rate, *v)
		}
	}
	return rate
}

// authorizedRate combines the rates of the flows of a rule: TS 29.513 table
// 7.3.3-2, "the sum of all Maximum Authorized Data Rate DL/UL for all the
// service data flows". Operator policy: limit is the most that is authorized.
func authorizedRate(flows []mediaFlow, limit uint64) (dl, ul uint64) {
	for _, f := range flows {
		dl = min(dl+min(f.dl, limit), limit)
		ul = min(ul+min(f.ul, limit), limit)
	}
	return dl, ul
}

// mergeForked is TS 29.514 Annex B.3.1, for an update with "sipForkInd"
// SEVERAL_DIALOGUES: "The PCF shall send additional PCC Rules or individual
// service data flow filters to already provided PCC rules ... The PCF shall
// authorize any additional media components and any increased QoS
// requirements for the previously authorized media components", and "the QoS
// authorized for a media component is equal to the highest QoS requested for
// that media component by any of the forked responses". "if a flow ID has been
// enabled in uplink or downlink direction or both way within previous service
// information, it shall remain enabled". A media component set to REMOVED
// "shall remain as authorized".
func mergeForked(prev, next map[string]*mediaService) map[string]*mediaService {
	out := make(map[string]*mediaService, len(prev)+len(next))
	for key, m := range next {
		out[key] = m
	}
	for key, p := range prev {
		n, ok := out[key]
		if !ok {
			out[key] = p
			continue
		}
		m := *n
		m.flows = slices.Clone(n.flows)
		for _, pf := range p.flows {
			i := slices.IndexFunc(m.flows, func(f mediaFlow) bool { return f.key == pf.key })
			if i < 0 {
				m.flows = append(m.flows, pf)
				continue
			}
			f := &m.flows[i]
			filters := slices.Clone(pf.filters)
			for _, x := range f.filters {
				if !slices.Contains(filters, x) {
					filters = append(filters, x)
				}
			}
			f.filters = filters
			f.dl, f.ul = max(f.dl, pf.dl), max(f.ul, pf.ul)
			f.status = bothEnabled(pf.status, f.status)
		}
		out[key] = &m
	}
	return out
}

// gates returns the flows by status, the media's first: a rule has one gate
// status, so RTCP is on its own while the media is not ENABLED.
func (m *mediaService) gates() [][]mediaFlow {
	var groups [][]mediaFlow
	for _, rtcp := range []bool{false, true} {
		for _, f := range m.flows {
			if f.rtcp != rtcp {
				continue
			}
			i := slices.IndexFunc(groups, func(g []mediaFlow) bool { return g[0].status == f.status })
			if i < 0 {
				groups = append(groups, []mediaFlow{f})
			} else {
				groups[i] = append(groups[i], f)
			}
		}
	}
	return groups
}

// buildAppRules makes the PCC rules of an app session, one per media
// component and gate status, with the QoS VoLTE uses over Rx. The rules of a
// component have the same 5QI and ARP, RTCP too (TS 29.513 table 7.3.3-1 NOTE
// 1), so they share its QoS flow.
//
// "The PCF shall set the appropriate gate status for the corresponding active
// PCC rule(s)" (TS 29.514 §4.2.2.3, §4.2.3.3): "the "flowStatus" attribute
// within the TrafficControlData data structure to which the PCC rule refers
// shall describe if uplink and/or downlink gate(s) is/are open or closed" (TS
// 29.512 §4.2.6.2.2). It is always sent: once a gate was closed, leaving it
// out would not open it.
//
// callARP, if not nil, replaces the ARP of the media type.
func buildAppRules(appID string, services map[string]*mediaService, callARP *arp) map[string]appRule {
	rules := make(map[string]appRule, len(services))
	for _, m := range services {
		for i, flows := range m.gates() {
			id := fmt.Sprintf("n5-%s-%d", appID, m.number)
			if i > 0 {
				id = fmt.Sprintf("%s-%d", id, i+1)
			}
			dl, ul := authorizedRate(flows, uint64(m.qos.DefaultBW))
			qd := qosDecision{
				QosID:   id,
				Var5qi:  int32ptr(int32(m.qos.QCI)),
				MaxbrUl: sbi.FormatBitRate(int(ul)),
				MaxbrDl: sbi.FormatBitRate(int(dl)),
				// As over Rx: dedicated IMS flows never pre-empt and may be pre-empted.
				Arp: &arp{PriorityLevel: int32(m.qos.ARPPriority), PreemptCap: "NOT_PREEMPT", PreemptVuln: "PREEMPTABLE"},
			}
			if callARP != nil {
				qd.Arp = callARP
			}
			if m.qos.GBR {
				qd.GbrUl, qd.GbrDl = qd.MaxbrUl, qd.MaxbrDl
			}
			var filters []flow
			for _, f := range flows {
				filters = append(filters, f.filters...)
			}
			rules[id] = appRule{
				PCC: pccRule{
					PccRuleID:  id,
					Precedence: int32ptr(int32(m.qos.Precedence)),
					RefQosData: []string{id},
					RefTcData:  []string{id},
					FlowInfos:  filters,
				},
				QoS: qd,
				TC:  trafficControlData{TcID: id, FlowStatus: flows[0].status},
			}
		}
	}
	return rules
}
