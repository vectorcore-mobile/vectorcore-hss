package cx

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"
)

// answerTimeout bounds the wait for an RTA or PPA when the caller's context
// has no deadline.
const answerTimeout = 10 * time.Second

// ErrNoAnswer means the S-CSCF did not answer an HSS-initiated request in
// time.
var ErrNoAnswer = errors.New("cx: no answer from the S-CSCF")

// AnswerResult is the outcome an RTA or PPA reports: Result-Code, or
// Experimental-Result-Code (TS 29.229 §6.2) when ResultCode is 0.
type AnswerResult struct {
	ResultCode             uint32
	ExperimentalResultCode uint32
	// EmergencyRegistered lists the Public-Identity of every
	// Identity-with-Emergency-Registration in an RTA (TS 29.229 §6.3.57):
	// identities the S-CSCF keeps because they are emergency registered.
	EmergencyRegistered []string
}

// Success reports DIAMETER_SUCCESS (RFC 6733 §7.1.2).
func (r AnswerResult) Success() bool { return r.ResultCode == diam.Success }

func (r AnswerResult) String() string {
	if r.ResultCode != 0 {
		return fmt.Sprintf("Result-Code %d", r.ResultCode)
	}
	return fmt.Sprintf("Experimental-Result-Code %d", r.ExperimentalResultCode)
}

// txKey identifies an HSS-initiated request: an answer carries the request's
// Hop-by-Hop and End-to-End Identifiers (RFC 6733 §3) and its Session-Id.
type txKey struct {
	hopByHop, endToEnd uint32
	sessionID          string
}

// exchange writes req to conn and waits for its answer, which HandleAnswer
// delivers.
func (h *Handlers) exchange(ctx context.Context, conn diam.Conn, req *diam.Message, sessionID string) (AnswerResult, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, answerTimeout)
		defer cancel()
	}
	key := txKey{req.Header.HopByHopID, req.Header.EndToEndID, sessionID}
	ch := make(chan *diam.Message, 1)
	h.pendingMu.Lock()
	h.pending[key] = ch
	h.pendingMu.Unlock()
	defer func() {
		h.pendingMu.Lock()
		delete(h.pending, key)
		h.pendingMu.Unlock()
	}()

	if _, err := req.WriteTo(conn); err != nil {
		return AnswerResult{}, err
	}
	select {
	case ans := <-ch:
		return answerResult(ans), nil
	case <-ctx.Done():
		return AnswerResult{}, ErrNoAnswer
	}
}

// HandleAnswer takes a Cx RTA or PPA and hands it to the request waiting for
// it. Answers nobody waits for (late, or unknown) are logged and dropped.
func (h *Handlers) HandleAnswer(_ diam.Conn, msg *diam.Message) {
	sid := ""
	if a, err := msg.FindAVP(avp.SessionID, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.UTF8String); ok {
			sid = string(v)
		}
	}
	key := txKey{msg.Header.HopByHopID, msg.Header.EndToEndID, sid}
	h.pendingMu.Lock()
	ch, ok := h.pending[key]
	h.pendingMu.Unlock()
	if !ok {
		h.log.Warn("cx: answer for no pending request",
			zap.Uint32("command_code", msg.Header.CommandCode), zap.String("session", sid),
			zap.Uint32("hop_by_hop_id", msg.Header.HopByHopID), zap.Uint32("end_to_end_id", msg.Header.EndToEndID))
		return
	}
	select {
	case ch <- msg:
	default: // a duplicate answer; the first one counts
	}
}

func answerResult(ans *diam.Message) AnswerResult {
	var r AnswerResult
	if a, err := ans.FindAVP(avp.ResultCode, 0); err == nil && a != nil {
		if v, ok := a.Data.(datatype.Unsigned32); ok {
			r.ResultCode = uint32(v)
		}
	}
	if a, err := ans.FindAVP(avp.ExperimentalResult, 0); err == nil && a != nil {
		if g, ok := a.Data.(*diam.GroupedAVP); ok {
			for _, c := range g.AVP {
				if c.Code == avp.ExperimentalResultCode {
					if v, ok := c.Data.(datatype.Unsigned32); ok {
						r.ExperimentalResultCode = uint32(v)
					}
				}
			}
		}
	}
	for _, a := range ans.AVP {
		if a.Code != avpIdentityWithEmergencyRegistration || a.VendorID != Vendor3GPP {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			continue
		}
		for _, c := range g.AVP {
			if c.Code == avpPublicIdentity && c.VendorID == Vendor3GPP {
				if v, ok := c.Data.(datatype.UTF8String); ok {
					r.EmergencyRegistered = append(r.EmergencyRegistered, string(v))
				}
			}
		}
	}
	return r
}

// newCxRequest starts an HSS-initiated Cx request: TS 29.229 §6.1.9 (RTR) and
// §6.1.11 (PPR) — header with the 'P' bit (PXY), Session-Id,
// Vendor-Specific-Application-Id, Auth-Session-State NO_STATE_MAINTAINED,
// Origin-Host/Realm, Destination-Host/Realm.
func (h *Handlers) newCxRequest(cmd uint32, tag, destHost, destRealm string) (*diam.Message, string) {
	sid := fmt.Sprintf("%s;%d;%s", h.originHost, time.Now().UnixNano(), tag)
	msg := diam.NewRequest(cmd, AppIDCx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	msg.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)),
		diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDCx)),
	}})
	msg.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1)) // NO_STATE_MAINTAINED
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(destHost))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(destRealm))
	return msg, sid
}
