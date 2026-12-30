package ausf

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// udmselect.go - which UDM is asked. TS 23.501 §6.3.8: "the NF consumers shall
// utilize the NRF to discover the UDM instance(s) unless UDM information is
// available by other means, e.g. locally configured on NF consumers".

// maxUDMTries limits the UDMs tried for one request; they share udmTimeout.
const maxUDMTries = 3

// suciRoutingIndicator is from the pattern of SupiOrSuci in TS 29.571.
var suciRoutingIndicator = regexp.MustCompile(`^suci-(?:0-[0-9]{3}-[0-9]{2,3}|[1-7]-.+)-([0-9]{1,4})-(?:0-0-.*|[a-fA-F1-9]-[0-9]{1,3}-[a-fA-F0-9]+)$`)

// udmAnswer is an answer of a UDM.
type udmAnswer struct {
	status   int
	location string
	body     []byte
	udm      string // API root of the UDM that gave it
	indirect bool   // through an SCP
}

// unavailable: the UDM did not do anything with the request. An SCP answers
// 504 for a UDM it cannot reach (TS 29.500 §6.10.8.2).
func (a *udmAnswer) unavailable() bool {
	switch a.status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case http.StatusInternalServerError:
		// DEVIATION(DEV-030): the Open5GS SCP answers 500 without a cause.
		var p problem
		json.Unmarshal(a.body, &p)
		return a.indirect && p.Cause == ""
	}
	return false
}

// errUDMUnreachable is a *problem that another UDM may solve.
type errUDMUnreachable struct{ *problem }

func (e errUDMUnreachable) Unwrap() error { return e.problem }

// udmRequest is a request to a UDM.
type udmRequest struct {
	method, ueID, path string
	body               []byte
	// udm is the UDM to try first, only it if there is no use in another one.
	udm  string
	only bool
}

// send does the request and returns the answer. An error means that there is no
// usable answer.
//
// TS 23.527 §6.5.3: "If a formerly selected NF Service Instance becomes
// unavailable, the NF Service Consumer may [...] select a different instance".
func (c *sbiUDMClient) send(ctx context.Context, r udmRequest) (*udmAnswer, error) {
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, udmTimeout)
	defer cancel()
	if c.discovery == nil {
		return plain(c.attempt(ctx, 1, c.apiRoot, r))
	}
	// try reports whether the result is final.
	var answer *udmAnswer
	var err error
	try := func(udm string, left int) bool {
		answer, err = c.attempt(ctx, left, udm, r)
		var unreachable errUDMUnreachable
		if !errors.As(err, &unreachable) && (err != nil || !answer.unavailable()) {
			return true
		}
		if caller.Err() != nil {
			return true // the AMF is gone, that says nothing about the UDM
		}
		c.discovery.Failed(udm)
		c.log.Warn("ausf: UDM does not answer", zap.String("udm", udm))
		return false
	}

	// The UDM of the vector first, without a look at the NRF.
	if r.udm != "" {
		left := 2
		if r.only {
			left = 1
		}
		if try(r.udm, left) || r.only {
			return plain(answer, err)
		}
	}
	udms, selectErr := c.selectUDMs(ctx, r.ueID)
	udms = slices.DeleteFunc(udms, func(udm string) bool { return udm == r.udm })
	if len(udms) == 0 {
		if r.udm != "" {
			return plain(answer, err) // of the first one
		}
		return nil, selectErr
	}
	tries := maxUDMTries
	if r.udm != "" {
		tries-- // it was the first
	}
	udms = udms[:min(len(udms), tries)]
	for i, udm := range udms {
		if try(udm, len(udms)-i) {
			break
		}
	}
	return plain(answer, err)
}

func plain(a *udmAnswer, err error) (*udmAnswer, error) {
	var unreachable errUDMUnreachable
	if errors.As(err, &unreachable) {
		return nil, unreachable.problem
	}
	return a, err
}

// share gives one of n tries its part of the time that is left.
func share(ctx context.Context, n int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || n < 2 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, time.Until(deadline)/time.Duration(n))
}

// selectUDMs returns the API roots of the UDMs for the UE, in the order to try
// them in. TS 23.501 §6.3.8 factor 1: the Routing Indicator of a SUCI; factor
// 3: "based on the SUPI range the UE's SUPI belongs to or based on the results
// of a discovery procedure with NRF using the UE's SUPI".
func (c *sbiUDMClient) selectUDMs(ctx context.Context, ueID string) ([]string, error) {
	all, err := c.discovery.All(ctx)
	if err != nil {
		return nil, c.discoveryError(err)
	}
	var fit []sbi.Target
	if isSUCI(ueID) {
		m := suciRoutingIndicator.FindStringSubmatch(ueID)
		for _, t := range all {
			if m == nil || t.ServesRoutingIndicator(m[1]) {
				fit = append(fit, t)
			}
		}
	} else {
		askNRF := false
		for _, t := range all {
			serves, known := t.ServesSUPI(ueID)
			if serves {
				fit = append(fit, t)
			}
			askNRF = askNRF || !known
		}
		if askNRF {
			found, err := c.discovery.ForSUPI(ctx, ueID)
			if err != nil {
				return nil, c.discoveryError(err)
			}
			fit = nil
			for _, t := range found {
				// The NRF may ignore the SUPI: "the NRF shall ignore the
				// unsupported query parameters" (TS 29.510 §5.3.2.2.2).
				if serves, known := t.ServesSUPI(ueID); serves || !known {
					fit = append(fit, t)
				}
			}
		}
	}
	if len(fit) == 0 {
		c.log.Error("ausf: the NRF knows no UDM for the UE", zap.Int("udms", len(all)))
		return nil, badAnswer("no UDM found for the UE")
	}
	return c.discovery.Order(fit), nil
}

func (c *sbiUDMClient) discoveryError(err error) *problem {
	c.log.Error("ausf: no UDM from the NRF", zap.Error(err))
	if errors.Is(err, sbi.ErrNoAnswer) {
		// UPSTREAM_SERVER_ERROR is for "a remote peer, e.g. [...] the UDM".
		return newProblem(http.StatusGatewayTimeout, causeUpstreamServerError, "no answer from the NRF")
	}
	return badAnswer("discovery of the UDM failed")
}
