package pcf

// features.go -- Npcf_PolicyAuthorization supported features (TS 29.514
// §5.8) and SIP forking (TS 29.514 §4.2.3.16, Annex B.3).

import (
	"strings"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// featIMSSBI is TS 29.514 table 5.8-1 feature 5, IMS_SBI: "Indicates
// support of the communication with the 5GC IMS NF service consumer via
// Service Based Interfaces".
const featIMSSBI = 5

// paFeatures are the Npcf_PolicyAuthorization features this PCF supports.
var paFeatures = []int{featIMSSBI}

// featureSupported reports whether feature n (numbered from 1) is set in a
// SupportedFeatures string: TS 29.571 §5.2.2, a hexadecimal bitmask where
// "the character representing features 1 to 4 shall appear last in the
// string", and missing characters mean the features are not supported.
func featureSupported(supp string, n int) bool {
	if n < 1 {
		return false
	}
	i := len(supp) - 1 - (n-1)/4
	if i < 0 {
		return false
	}
	v := hexValue(supp[i])
	return v >= 0 && v&(1<<((n-1)%4)) != 0
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// negotiateFeatures is TS 29.500 §6.6.2: "The HTTP server shall determine
// the supported features for the corresponding resource by comparing the
// supported features indicated by the client with the supported features
// the HTTP server supports. Features that are supported both by the client
// and the server are supported for that resource." "0" when none are.
func negotiateFeatures(offered string) string {
	var common []int
	for _, n := range paFeatures {
		if featureSupported(offered, n) {
			common = append(common, n)
		}
	}
	return encodeFeatures(common)
}

func encodeFeatures(features []int) string {
	top := 0
	for _, n := range features {
		if n > top {
			top = n
		}
	}
	if top == 0 {
		return "0"
	}
	digits := make([]int, (top+3)/4)
	for _, n := range features {
		digits[len(digits)-1-(n-1)/4] |= 1 << ((n - 1) % 4)
	}
	var b strings.Builder
	for _, d := range digits {
		b.WriteByte("0123456789ABCDEF"[d])
	}
	return b.String()
}

// mergeForkedRules is TS 29.514 Annex B.3.1, for an update with "sipForkInd"
// SEVERAL_DIALOGUES: "The PCF shall send additional PCC Rules or individual
// service data flow filters to already provided PCC rules ... The PCF shall
// authorize any additional media components and any increased QoS
// requirements for the previously authorized media components", and "the
// QoS authorized for a media component is equal to the highest QoS
// requested for that media component by any of the forked responses". A
// flow once enabled "shall remain enabled": the earlier rules' flows are
// kept.
func mergeForkedRules(old, cur map[string]appRule) map[string]appRule {
	out := make(map[string]appRule, len(old)+len(cur))
	for id, r := range cur {
		out[id] = r
	}
	for id, o := range old {
		n, ok := out[id]
		if !ok {
			out[id] = o
			continue
		}
		flows := append([]flow(nil), o.PCC.FlowInfos...)
		for _, f := range n.PCC.FlowInfos {
			if !containsFlow(flows, f) {
				flows = append(flows, f)
			}
		}
		n.PCC.FlowInfos = flows
		n.QoS.MaxbrUl = maxBitRate(o.QoS.MaxbrUl, n.QoS.MaxbrUl)
		n.QoS.MaxbrDl = maxBitRate(o.QoS.MaxbrDl, n.QoS.MaxbrDl)
		n.QoS.GbrUl = maxBitRate(o.QoS.GbrUl, n.QoS.GbrUl)
		n.QoS.GbrDl = maxBitRate(o.QoS.GbrDl, n.QoS.GbrDl)
		out[id] = n
	}
	return out
}

func containsFlow(flows []flow, f flow) bool {
	for _, g := range flows {
		if g == f {
			return true
		}
	}
	return false
}

// maxBitRate returns the higher of two BitRate strings (TS 29.571), the
// set one if only one is.
func maxBitRate(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	va, errA := sbi.ParseBitRate(a)
	vb, errB := sbi.ParseBitRate(b)
	if errA != nil {
		return b
	}
	if errB != nil || va > vb {
		return a
	}
	return b
}
