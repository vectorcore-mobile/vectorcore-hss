package rx

import (
	"math"
	"slices"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
)

// Service information of an Rx session. TS 29.214 §4.4.1: "the PCRF shall
// store the received Service Information"; §4.4.2: on a modification "the PCRF
// shall update the Service Information with the new information received".

// serviceComponent is the service information of one media component. A nil
// value was never provided.
type serviceComponent struct {
	number       uint32
	mediaType    *datatype.Enumerated
	maxDL, maxUL *datatype.Unsigned32
	rr, rs       *datatype.Unsigned32
	status       *datatype.Enumerated
	flows        []serviceFlow
}

// serviceFlow is one Media-Sub-Component.
type serviceFlow struct {
	number       uint32
	descriptions []string
	usage        *datatype.Enumerated
	maxDL, maxUL *datatype.Unsigned32
	status       *datatype.Enumerated
}

// mergeComponent returns prev (nil: none) updated with mc. TS 29.214 §5.3.16:
// "if optional AVP(s) within a Media-Component-Description AVP are omitted,
// but corresponding information has been provided in previous Diameter
// messages, the previous information for the corresponding IP flow(s) remains
// valid." §5.3.18 says the same of a Media-Sub-Component, "unless new
// information is provided within the encapsulating Media-Component-Description
// AVP", and: "If Flow-Description AVP(s) are supplied, they replace all
// previous Flow-Description AVP(s)". prev is not changed.
//
// Flow-Status REMOVED takes flows out for good (§5.3.11, §5.3.16, §5.3.18);
// nil is returned when none is left.
func mergeComponent(prev *serviceComponent, mc MediaComponentDescription) *serviceComponent {
	c := &serviceComponent{number: uint32(mc.MediaComponentNumber)}
	if prev != nil {
		*c = *prev
		c.flows = append([]serviceFlow(nil), prev.flows...)
	}
	if mc.MediaType != nil {
		c.mediaType = mc.MediaType
	}
	if mc.MaxRequestedBWDL != nil {
		c.maxDL = mc.MaxRequestedBWDL
		for i := range c.flows {
			c.flows[i].maxDL = nil
		}
	}
	if mc.MaxRequestedBWUL != nil {
		c.maxUL = mc.MaxRequestedBWUL
		for i := range c.flows {
			c.flows[i].maxUL = nil
		}
	}
	if mc.RRBandwidth != nil {
		c.rr = mc.RRBandwidth
	}
	if mc.RSBandwidth != nil {
		c.rs = mc.RSBandwidth
	}
	if mc.FlowStatus != nil {
		c.status = mc.FlowStatus
		for i := range c.flows {
			c.flows[i].status = nil
		}
	}
	old := len(c.flows) // flows[:old] are from previous messages
	for _, sc := range mc.MediaSubComponents {
		f := serviceFlow{number: uint32(sc.FlowNumber)}
		at := -1
		for i := range c.flows[:old] {
			if c.flows[i].number == f.number {
				f, at = c.flows[i], i
				break
			}
		}
		var fds []string
		for _, fd := range sc.FlowDescriptions {
			if s := string(fd); s != "" {
				fds = append(fds, s)
			}
		}
		if len(fds) > 0 {
			f.descriptions = fds
		}
		if sc.FlowUsage != nil {
			f.usage = sc.FlowUsage
		}
		if sc.MaxRequestedBWDL != nil {
			f.maxDL = sc.MaxRequestedBWDL
		}
		if sc.MaxRequestedBWUL != nil {
			f.maxUL = sc.MaxRequestedBWUL
		}
		if sc.FlowStatus != nil {
			f.status = sc.FlowStatus
		}
		if at >= 0 {
			c.flows[at] = f
		} else {
			c.flows = append(c.flows, f)
		}
	}
	all := len(c.flows)
	c.flows = slices.DeleteFunc(c.flows, func(f serviceFlow) bool { return c.statusOf(f) == flowStatusRemoved })
	if len(c.flows) == 0 && (all > 0 || c.statusOf(serviceFlow{}) == flowStatusRemoved) {
		return nil
	}
	return c
}

// mergeForked is mergeComponent for an AAR with SIP-Forking-Indication
// SEVERAL_DIALOGUES (TS 29.214 §A.3.1): the filters are added to the previous
// ones; "the QoS authorized for a media component is equal to the highest QoS
// requested for that media component by any of the forked responses"; "if a
// flow ID has been enabled in uplink or downlink direction or both way within
// previous service information, it shall remain enabled"; and on REMOVED "the
// PCRF shall not take any action on that media component(s)".
func mergeForked(prev *serviceComponent, mc MediaComponentDescription) *serviceComponent {
	if prev == nil {
		return mergeComponent(nil, mc)
	}
	c := mergeComponent(prev, mc)
	if c == nil {
		return prev
	}
	for _, p := range prev.flows {
		p.maxDL, p.maxUL = firstSet(p.maxDL, prev.maxDL), firstSet(p.maxUL, prev.maxUL)
		status := prev.statusOf(p)
		i := slices.IndexFunc(c.flows, func(f serviceFlow) bool { return f.number == p.number })
		if i < 0 { // removed by this dialogue only
			p.status = &status
			c.flows = append(c.flows, p)
			continue
		}
		f := &c.flows[i]
		descriptions := slices.Clone(p.descriptions)
		for _, fd := range f.descriptions {
			if !slices.Contains(descriptions, fd) {
				descriptions = append(descriptions, fd)
			}
		}
		f.descriptions = descriptions
		higher := highestRate
		if f.imsUsage() == policy.IMSFlowUsageRTCP {
			higher = highest // the media's rate, see rtcpRate
		}
		f.maxDL = higher(p.maxDL, firstSet(f.maxDL, c.maxDL))
		f.maxUL = higher(p.maxUL, firstSet(f.maxUL, c.maxUL))
		status = bothEnabled(status, c.statusOf(*f))
		f.status = &status
	}
	if len(prev.flows) == 0 {
		status := bothEnabled(prev.statusOf(serviceFlow{}), c.statusOf(serviceFlow{}))
		c.status = &status
		c.maxDL, c.maxUL = highestRate(prev.maxDL, c.maxDL), highestRate(prev.maxUL, c.maxUL)
	}
	c.rr, c.rs = highest(prev.rr, c.rr), highest(prev.rs, c.rs)
	return c
}

// firstSet returns a, or b when a was not provided.
func firstSet(a, b *datatype.Unsigned32) *datatype.Unsigned32 {
	if a != nil {
		return a
	}
	return b
}

// highest returns the higher of two values, of which either may be missing.
func highest(a, b *datatype.Unsigned32) *datatype.Unsigned32 {
	if a == nil || (b != nil && *b > *a) {
		return b
	}
	return a
}

// highestRate is highest for a media rate: without a value the operator's
// applied, the most that is authorized (see bandwidth), so that stays.
func highestRate(prev, next *datatype.Unsigned32) *datatype.Unsigned32 {
	if prev == nil || *prev == 0 {
		most := datatype.Unsigned32(math.MaxUint32)
		return &most
	}
	return highest(prev, next)
}

// bothEnabled is the Flow-Status that enables what a or b enables.
func bothEnabled(a, b datatype.Enumerated) datatype.Enumerated {
	switch {
	case a == b || b == flowStatusDisabled:
		return a
	case a == flowStatusDisabled:
		return b
	}
	return flowStatusEnabled // one of them ENABLED, or uplink and downlink
}

// statusOf is the Flow-Status of a flow of the component: its own, else the
// component's (§5.3.16, §5.3.18), else ENABLED, as before Flow-Status was
// read. "The corresponding RTCP IP Flows in both directions shall be enabled
// even if the Flow-Status AVP under the Media-Sub-Component AVP is set to
// ENABLED-UPLINK, ENABLED-DOWNLINK, ENABLED, or DISABLED" (§4.4.3).
func (c *serviceComponent) statusOf(f serviceFlow) datatype.Enumerated {
	status := datatype.Enumerated(flowStatusEnabled)
	if f.status != nil {
		status = *f.status
	} else if c.status != nil {
		status = *c.status
	}
	if f.imsUsage() == policy.IMSFlowUsageRTCP && status != flowStatusRemoved {
		return flowStatusEnabled
	}
	return status
}

// flowGroup is the flows of a component that one PCC rule can carry: a rule
// has one Flow-Status (TS 29.212 §4.5.2.3).
type flowGroup struct {
	status datatype.Enumerated
	flows  []serviceFlow
}

// groups returns the flows by Flow-Status, the media's first: RTCP is in a
// group of its own only while the media is not ENABLED.
func (c *serviceComponent) groups() []flowGroup {
	if len(c.flows) == 0 {
		return []flowGroup{{status: c.statusOf(serviceFlow{})}}
	}
	var groups []flowGroup
	add := func(f serviceFlow) {
		status := c.statusOf(f)
		for i := range groups {
			if groups[i].status == status {
				groups[i].flows = append(groups[i].flows, f)
				return
			}
		}
		groups = append(groups, flowGroup{status, []serviceFlow{f}})
	}
	for _, rtcp := range []bool{false, true} {
		for _, f := range c.flows {
			if (f.imsUsage() == policy.IMSFlowUsageRTCP) == rtcp {
				add(f)
			}
		}
	}
	return groups
}

func (f serviceFlow) imsUsage() policy.IMSFlowUsage {
	if f.usage != nil {
		switch *f.usage {
		case FlowUsageRTCP:
			return policy.IMSFlowUsageRTCP
		case FlowUsageAFSignalling:
			return policy.IMSFlowUsageAFSignalling
		}
	}
	return policy.IMSFlowUsageNoInfo // "NO_INFORMATION is the default value" (§5.3.12)
}

// imsMediaType maps the Media-Type (TS 29.214 §5.3.19) to the shared IMS
// media type. A component that never had one counts as AUDIO (0).
func (c *serviceComponent) imsMediaType() policy.IMSMediaType {
	if c.mediaType == nil {
		return policy.IMSMediaAudio
	}
	switch *c.mediaType {
	case MediaTypeAudio:
		return policy.IMSMediaAudio
	case MediaTypeVideo:
		return policy.IMSMediaVideo
	case MediaTypeControl:
		return policy.IMSMediaControl
	default:
		return policy.IMSMediaOther
	}
}

// signalling reports whether the component describes AF signalling (see
// policy.IsIMSSignalling).
func (c *serviceComponent) signalling() bool {
	usages := make([]policy.IMSFlowUsage, 0, len(c.flows))
	for _, f := range c.flows {
		usages = append(usages, f.imsUsage())
	}
	return policy.IsIMSSignalling(c.imsMediaType(), usages)
}

// bandwidth is the authorized data rate of a rule for flows: the sum of the
// rates of the flows (TS 29.213 table 6.3.2). By table 6.3.1 the rate of a
// flow is its Max-Requested-Bandwidth, "ELSE as set by the operator", here
// operatorBW. The value of a Media-Sub-Component "takes precedence" over that
// of the component, which "applies separately to each media subcomponent
// except for RTCP" (TS 29.214 §5.3.16, §5.3.18). For RTCP see rtcpRate.
//
// Operator policy: a request of 0 counts as absent, and operatorBW is also
// the most that is authorized.
func (c *serviceComponent) bandwidth(flows []serviceFlow, operatorBW uint32) (dl, ul uint32) {
	rate := func(f serviceFlow, flow, component *datatype.Unsigned32) uint64 {
		media := uint64(operatorBW)
		if flow != nil && *flow > 0 {
			media = uint64(*flow)
		} else if component != nil && *component > 0 {
			media = uint64(*component)
		}
		if f.imsUsage() == policy.IMSFlowUsageRTCP {
			return c.rtcpRate(media)
		}
		return media
	}
	if len(flows) == 0 {
		flows = []serviceFlow{{}}
	}
	var sumDL, sumUL uint64
	for _, f := range flows {
		sumDL += rate(f, f.maxDL, c.maxDL)
		sumUL += rate(f, f.maxUL, c.maxUL)
	}
	limit := uint64(operatorBW)
	return uint32(min(sumDL, limit)), uint32(min(sumUL, limit))
}

// rtcpRate is the rate of an RTCP flow (TS 29.213 table 6.3.1): RS- plus
// RR-Bandwidth when both are present, else 5% of the media's rate or the one
// that is present, whichever is higher.
func (c *serviceComponent) rtcpRate(media uint64) uint64 {
	if c.rr != nil && c.rs != nil {
		return uint64(*c.rr) + uint64(*c.rs)
	}
	rate := media / 20
	for _, v := range []*datatype.Unsigned32{c.rr, c.rs} {
		if v != nil {
			rate = max(rate, uint64(*v))
		}
	}
	return rate
}

// filterRestriction returns the restriction of TS 29.214 §5.3.8 that an Rx
// Flow-Description does not observe, or "".
func filterRestriction(filter string) string {
	tokens := strings.Fields(strings.ToLower(filter))
	if len(tokens) == 0 {
		return ""
	}
	if tokens[0] != "permit" {
		return `only the Action "permit" shall be used`
	}
	end := 0 // tokens since "from" or "to": 1 the address, 2 the port
	to := false
	for _, t := range tokens[1:] {
		switch {
		case t == "from":
			end = 1
			continue
		case t == "to" && !to:
			end, to = 1, true
			continue
		case end == 0:
			continue
		case t == "assigned":
			return `the keyword "assigned" shall not be used`
		case strings.HasPrefix(t, "!"):
			return `the invert modifier "!" for addresses shall not be used`
		case end == 2 && t[0] >= '0' && t[0] <= '9':
			if strings.ContainsAny(t, ",-") {
				return "lists or ranges shall not be used"
			}
		case end >= 2:
			return `no "options" shall be used`
		}
		end++
	}
	return ""
}

// restrictedFilter returns the first Flow-Description of the AAR that breaks
// a restriction, and the restriction.
func restrictedFilter(components []MediaComponentDescription) (filter, restriction string) {
	for _, mc := range components {
		for _, sc := range mc.MediaSubComponents {
			for _, fd := range sc.FlowDescriptions {
				if r := filterRestriction(string(fd)); r != "" {
					return string(fd), r
				}
			}
		}
	}
	return "", ""
}
