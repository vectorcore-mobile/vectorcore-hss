package geored

// hooks.go -- calls into the rest of the node when a peer's event needs
// more than a database write.

import "sync/atomic"

// Hooks are set after the listener starts (the Diameter server is built
// later), so each is held atomically. A nil *Hooks has none.
type Hooks struct {
	gxSessionDeleted atomic.Pointer[func(pcrfSessionID string)]
}

// OnGxSessionDeleted registers f, called with the Gx Session-Id of each
// gx_session_del event from a peer: the IP-CAN session ended by a CCR-T
// that reached that peer. The Rx sessions bound to it are held in memory
// by the node that received their AAR, which may be this one; TS 29.214
// §4.4.6.1: "When an IP-CAN session is terminated, the PCRF shall inform
// the AF about the IP-CAN session termination by sending an ASR".
func (h *Hooks) OnGxSessionDeleted(f func(pcrfSessionID string)) {
	h.gxSessionDeleted.Store(&f)
}

func (h *Hooks) gxSessionDeletedFunc() func(string) {
	if h == nil {
		return nil
	}
	if f := h.gxSessionDeleted.Load(); f != nil {
		return *f
	}
	return nil
}
