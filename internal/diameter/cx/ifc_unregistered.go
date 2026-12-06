package cx

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

// sessionCaseTerminatingUnregistered is SessionCase 2, TERMINATING_UNREGISTERED
// (TS 29.228 Annex E, tDirectionOfRequest).
const sessionCaseTerminatingUnregistered = 2

// profilePartRegistered is ProfilePartIndicator 0, REGISTERED (TS 29.228
// Annex E, tProfilePartIndicator).
const profilePartRegistered = 0

// Cx user profile elements read here (TS 29.228 Annex E).
type cxUserProfile struct {
	ServiceProfiles []struct {
		IFCs []cxIFC `xml:"InitialFilterCriteria"`
	} `xml:"ServiceProfile"`
}

type cxIFC struct {
	ProfilePartIndicator *string    `xml:"ProfilePartIndicator"`
	TriggerPoint         *cxTrigger `xml:"TriggerPoint"`
}

type cxTrigger struct {
	ConditionTypeCNF string  `xml:"ConditionTypeCNF"`
	SPTs             []cxSPT `xml:"SPT"`
}

type cxSPT struct {
	ConditionNegated string   `xml:"ConditionNegated"`
	Groups           []string `xml:"Group"`
	SessionCase      *string  `xml:"SessionCase"`
}

// hasTerminatingUnregisteredService reports whether the Cx user profile
// (TS 29.228 Annex E) has "terminating services related to the unregistered
// state" (TS 29.228 §6.1.4.1 step 3).
//
// TS 29.228 does not define that phrase further. It is read here as "an iFC
// of the profile can trigger for SessionCase TERMINATING_UNREGISTERED", the
// only description of unregistered terminating services in TS 29.228
// (Annex B.2.3 Session Case class). Per Annex B.2.2 and B.2.3:
//   - an iFC with ProfilePartIndicator REGISTERED belongs only to the
//     registered part of the profile and does not count;
//   - an iFC with no TriggerPoint triggers unconditionally and counts;
//   - otherwise the TriggerPoint (CNF or DNF, Annex C) counts when it can be
//     true with SessionCase = TERMINATING_UNREGISTERED. A SessionCase SPT is
//     then true or false (a negated SessionCase other than 2 is true, NOTE in
//     B.2.3); every other SPT depends on the request and is taken as able to
//     be either value.
//
// OPEN: iFCs referenced by SharedIFCSetID (TS 29.228 §6.6.3) are held by the
// S-CSCF, not in this profile, and are not considered.
func hasTerminatingUnregisteredService(userData string) (bool, error) {
	var p cxUserProfile
	if err := xml.Unmarshal([]byte(userData), &p); err != nil {
		return false, fmt.Errorf("parse user profile: %w", err)
	}
	for _, sp := range p.ServiceProfiles {
		for _, ifc := range sp.IFCs {
			if ifc.ProfilePartIndicator != nil {
				v, err := strconv.Atoi(strings.TrimSpace(*ifc.ProfilePartIndicator))
				if err != nil {
					return false, fmt.Errorf("ProfilePartIndicator %q: %w", *ifc.ProfilePartIndicator, err)
				}
				if v == profilePartRegistered {
					continue
				}
			}
			if ifc.TriggerPoint == nil {
				return true, nil
			}
			ok, err := ifc.TriggerPoint.canMatchTerminatingUnregistered()
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
	}
	return false, nil
}

// sptValue is an SPT's truth value with SessionCase = TERMINATING_UNREGISTERED.
type sptValue int

const (
	sptFalse sptValue = iota
	sptTrue
	sptEither // depends on the request
)

func (t *cxTrigger) canMatchTerminatingUnregistered() (bool, error) {
	cnf, err := parseTBool(t.ConditionTypeCNF)
	if err != nil {
		return false, fmt.Errorf("ConditionTypeCNF: %w", err)
	}
	if len(t.SPTs) == 0 {
		return false, fmt.Errorf("TriggerPoint without SPT") // Annex E: SPT (1 to n)
	}
	// Group value → truth values of its SPTs. An SPT may be in several groups.
	groups := map[string][]sptValue{}
	for _, s := range t.SPTs {
		v, err := s.value()
		if err != nil {
			return false, err
		}
		if len(s.Groups) == 0 {
			return false, fmt.Errorf("SPT without Group") // Annex E: Group (1 to n)
		}
		for _, g := range s.Groups {
			g = strings.TrimSpace(g)
			groups[g] = append(groups[g], v)
		}
	}
	if cnf {
		// CNF: AND of ORed groups. Every group needs an SPT that can be true.
		for _, vs := range groups {
			if !anyCanBeTrue(vs) {
				return false, nil
			}
		}
		return true, nil
	}
	// DNF: OR of ANDed groups. One group needs no SPT that is false.
	for _, vs := range groups {
		if !anyFalse(vs) {
			return true, nil
		}
	}
	return false, nil
}

func (s cxSPT) value() (sptValue, error) {
	negated := false
	if strings.TrimSpace(s.ConditionNegated) != "" { // ConditionNegated (0 to 1)
		var err error
		if negated, err = parseTBool(s.ConditionNegated); err != nil {
			return sptFalse, fmt.Errorf("ConditionNegated: %w", err)
		}
	}
	if s.SessionCase == nil {
		return sptEither, nil
	}
	c, err := strconv.Atoi(strings.TrimSpace(*s.SessionCase))
	if err != nil {
		return sptFalse, fmt.Errorf("SessionCase %q: %w", *s.SessionCase, err)
	}
	if (c == sessionCaseTerminatingUnregistered) != negated {
		return sptTrue, nil
	}
	return sptFalse, nil
}

// parseTBool reads tBool (TS 29.228 Annex E: boolean, 0 false, 1 true). The
// XML Schema boolean lexical forms "false" and "true" are accepted too.
func parseTBool(s string) (bool, error) {
	switch strings.TrimSpace(s) {
	case "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, fmt.Errorf("invalid boolean %q", s)
}

func anyCanBeTrue(vs []sptValue) bool {
	for _, v := range vs {
		if v != sptFalse {
			return true
		}
	}
	return false
}

func anyFalse(vs []sptValue) bool {
	for _, v := range vs {
		if v == sptFalse {
			return true
		}
	}
	return false
}
