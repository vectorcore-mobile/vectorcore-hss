package policy

import "strings"

// FilterRestriction returns the restriction of TS 29.214 §5.3.8 that a
// Flow-Description (Rx) or FlowDescription (N5, TS 29.514 table 5.6.3.2-1:
// "Refer to clause 5.3.8 of 3GPP TS 29.214") does not observe, or "".
func FilterRestriction(filter string) string {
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
