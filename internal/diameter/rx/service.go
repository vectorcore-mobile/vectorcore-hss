package rx

import (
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
	flows        []serviceFlow
}

// serviceFlow is one Media-Sub-Component.
type serviceFlow struct {
	number       uint32
	descriptions []string
	usage        *datatype.Enumerated
	maxDL, maxUL *datatype.Unsigned32
}

// mergeComponent returns prev (nil: none) updated with mc. TS 29.214 §5.3.16:
// "if optional AVP(s) within a Media-Component-Description AVP are omitted,
// but corresponding information has been provided in previous Diameter
// messages, the previous information for the corresponding IP flow(s) remains
// valid." §5.3.18 says the same of a Media-Sub-Component, "unless new
// information is provided within the encapsulating Media-Component-Description
// AVP", and: "If Flow-Description AVP(s) are supplied, they replace all
// previous Flow-Description AVP(s)". prev is not changed.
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
		if at >= 0 {
			c.flows[at] = f
		} else {
			c.flows = append(c.flows, f)
		}
	}
	return c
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

// mediaBandwidth is the authorized data rate of the component's media, not of
// its RTCP flows (TS 29.213 §6.3, tables 6.3.1 and 6.3.2): the sum over the
// flows of the Max-Requested-Bandwidth, "ELSE as set by the operator", here
// operatorBW. The value of a Media-Sub-Component "takes precedence" over that
// of the component, which "applies separately to each media subcomponent
// except for RTCP" (TS 29.214 §5.3.16, §5.3.18). RR- and RS-Bandwidth are the
// rate of RTCP only (§5.3.20, §5.3.21).
//
// Operator policy: a request of 0 counts as absent, and operatorBW is also
// the most that is authorized.
func (c *serviceComponent) mediaBandwidth(operatorBW uint32) (dl, ul uint32) {
	rate := func(flow, component *datatype.Unsigned32) uint64 {
		switch {
		case flow != nil && *flow > 0:
			return uint64(*flow)
		case component != nil && *component > 0:
			return uint64(*component)
		}
		return uint64(operatorBW)
	}
	var sumDL, sumUL uint64
	n := 0
	for _, f := range c.flows {
		if f.imsUsage() != policy.IMSFlowUsageRTCP {
			sumDL += rate(f.maxDL, c.maxDL)
			sumUL += rate(f.maxUL, c.maxUL)
			n++
		}
	}
	if n == 0 {
		sumDL, sumUL = rate(nil, c.maxDL), rate(nil, c.maxUL)
	}
	limit := uint64(operatorBW)
	return uint32(min(sumDL, limit)), uint32(min(sumUL, limit))
}
