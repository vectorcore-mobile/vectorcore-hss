package rx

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

const (
	cmdASR = uint32(274)

	// AbortCauseBearerReleased, Abort-Cause (TS 29.214 §5.3.1).
	AbortCauseBearerReleased = 0

	// asaTimeout bounds the wait for the ASA.
	asaTimeout = 10 * time.Second
	// abortGrace is how long an aborted Rx session waits for the AF's STR
	// (TS 29.214 §4.4.6.1) before the PCRF drops it. No spec timer; it only
	// keeps a session the AF never ends from staying forever.
	abortGrace = 30 * time.Second
)

var errNoASA = errors.New("rx: no ASA from the AF")

// txKey identifies a PCRF-initiated Rx request: the answer carries its
// Hop-by-Hop and End-to-End Identifiers (RFC 6733 §3) and its Session-Id.
type txKey struct {
	hopByHop, endToEnd uint32
	sessionID          string
}

// GxSessionTerminated is called when the Gx session gxSessionID ends
// (CCR-T). TS 29.214 §4.4.6.1: "When an IP-CAN session is terminated, the
// PCRF shall inform the AF about the IP-CAN session termination by sending
// an ASR (abort session request) command to the AF on each active Rx
// Diameter session." TS 29.213 §4.x (IP-CAN session termination) steps 4,
// 9-12: every AF session bound to the removed IP-CAN session gets an ASR;
// the AF answers with an ASA, then an STR.
//
// Each bound Rx session, the AF signalling one included, is marked aborted
// and gets an ASR in the background. It is dropped when its STR arrives, or
// after abortGrace if none does (no ASA, an error ASA, or no STR).
func (h *Handlers) GxSessionTerminated(gxSessionID string) {
	type target struct{ sid, host, realm string }
	var targets []target
	h.mu.Lock()
	for sid, s := range h.sessions {
		if s.gxSessionID == gxSessionID && !s.aborted {
			s.aborted = true
			targets = append(targets, target{sid, s.afHost, s.afRealm})
		}
	}
	h.mu.Unlock()

	for _, t := range targets {
		t := t
		h.async(func() { h.sendASR(t.sid, t.host, t.realm) })
		h.afterFunc(h.abortGrace, func() { h.dropAborted(t.sid) })
	}
	if len(targets) > 0 {
		h.log.Info("rx: Gx session ended, aborting bound Rx sessions",
			zap.String("gx_session", gxSessionID), zap.Int("rx_sessions", len(targets)))
	}
}

// sendASR sends the Abort-Session-Request for one Rx session (TS 29.214
// §5.6.7) and logs the ASA.
func (h *Handlers) sendASR(sid, afHost, afRealm string) {
	res, err := h.exchangeASR(sid, afHost, afRealm)
	switch {
	case err != nil:
		h.log.Warn("rx: ASR failed", zap.String("session", sid), zap.String("af", afHost), zap.Error(err))
	case res != diam.Success:
		h.log.Warn("rx: ASA error", zap.String("session", sid), zap.String("af", afHost), zap.Uint32("result_code", res))
	default:
		h.log.Debug("rx: ASA", zap.String("session", sid), zap.String("af", afHost))
	}
}

func (h *Handlers) exchangeASR(sid, afHost, afRealm string) (uint32, error) {
	if afHost == "" || afRealm == "" {
		return 0, fmt.Errorf("rx: AF Origin-Host/Realm not known for the Rx session")
	}
	conn, ok := h.peers.GetConn(afHost)
	if !ok {
		return 0, fmt.Errorf("rx: AF %q not connected", afHost)
	}
	msg := diam.NewRequest(cmdASR, AppIDRx, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(afRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(afHost))
	msg.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(AppIDRx))
	// OPEN: TS 29.214 §4.4.6.1 names no Abort-Cause for IP-CAN session
	// termination. BEARER_RELEASED (§5.3.1: "the bearer has been
	// deactivated as a result from normal signalling handling") is sent;
	// operator decision 2026-12-06.
	msg.NewAVP(avpAbortCause, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(AbortCauseBearerReleased))

	key := txKey{msg.Header.HopByHopID, msg.Header.EndToEndID, sid}
	ch := make(chan *diam.Message, 1)
	h.pendingMu.Lock()
	h.pending[key] = ch
	h.pendingMu.Unlock()
	defer func() {
		h.pendingMu.Lock()
		delete(h.pending, key)
		h.pendingMu.Unlock()
	}()
	if _, err := msg.WriteTo(conn); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), h.asaTimeout)
	defer cancel()
	select {
	case ans := <-ch:
		if a, err := ans.FindAVP(avp.ResultCode, 0); err == nil && a != nil {
			if v, ok := a.Data.(datatype.Unsigned32); ok {
				return uint32(v), nil
			}
		}
		return 0, fmt.Errorf("rx: ASA without Result-Code (RFC 6733 §8.5.2)")
	case <-ctx.Done():
		return 0, errNoASA
	}
}

// HandleAnswer takes an Rx ASA and hands it to the ASR waiting for it.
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
		h.log.Warn("rx: answer for no pending request", zap.Uint32("command_code", msg.Header.CommandCode), zap.String("session", sid))
		return
	}
	select {
	case ch <- msg:
	default:
	}
}

// dropAborted removes an aborted Rx session the AF has not ended with an STR.
func (h *Handlers) dropAborted(sid string) {
	h.mu.Lock()
	s, ok := h.sessions[sid]
	if ok && s.aborted {
		delete(h.sessions, sid)
	}
	h.mu.Unlock()
	if ok && s.aborted {
		h.log.Warn("rx: no STR after the ASR; Rx session dropped", zap.String("session", sid), zap.String("af", s.afHost))
	}
}
