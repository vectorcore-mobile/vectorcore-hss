package s6a

import (
	"context"
	"fmt"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"
)

const (
	avpIDRFlags = uint32(1490) // TS 29.272 §7.3.103; table 7.3.1: M, V
	// IDRFlagPCSCFRestorationRequest, IDR-Flags bit 8 (table 7.3.103/1).
	IDRFlagPCSCFRestorationRequest = uint32(1 << 8)
)

// PCSCFRestorationSupported reports whether a serving node of the subscriber
// with this IMSI supports HSS-based P-CSCF restoration (TS 23.380 §5.4.2.1
// step 5; TS 29.228 §6.1.2.1). Only the MME counts: the HSS keeps no
// feature support, realm or peer for a serving SGSN.
func (h *Handlers) PCSCFRestorationSupported(ctx context.Context, imsi string) (bool, error) {
	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err != nil {
		return false, err
	}
	return sub.ServingMME != nil && *sub.ServingMME != "" &&
		sub.MMEPCSCFRestoration != nil && *sub.MMEPCSCFRestoration, nil
}

// RequestPCSCFRestoration asks the serving MME to execute HSS-based P-CSCF
// restoration (TS 23.380 §5.4.2.1 step 5): an IDR with the "P-CSCF
// Restoration Request" bit in IDR-Flags, "if supported by the MME/SGSN", and
// an empty Subscription-Data since the IDR has no other purpose (TS 29.272
// §5.2.2.1.2). Sent in the background; the IDA is logged.
func (h *Handlers) RequestPCSCFRestoration(imsi string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
		defer cancel()
		if err := h.sendPCSCFRestorationIDR(ctx, imsi); err != nil {
			h.log.Warn("s6a: P-CSCF restoration IDR not sent", zap.String("imsi", imsi), zap.Error(err))
		}
	}()
}

func (h *Handlers) sendPCSCFRestorationIDR(ctx context.Context, imsi string) error {
	sub, err := h.store.GetSubscriberByIMSI(ctx, imsi)
	if err != nil {
		return err
	}
	if sub.ServingMME == nil || *sub.ServingMME == "" {
		return fmt.Errorf("no serving MME")
	}
	// TS 29.272 table 7.3.10/2 bit 16: without it in the ULR "the HSS shall
	// not send subsequent IDR commands requesting the execution of
	// HSS-based P-CSCF restoration procedures".
	if sub.MMEPCSCFRestoration == nil || !*sub.MMEPCSCFRestoration {
		return fmt.Errorf("serving MME %s did not indicate P-CSCF Restoration", *sub.ServingMME)
	}
	destHost := *sub.ServingMME
	conn, ok := h.peers.GetConn(destHost)
	if !ok {
		return fmt.Errorf("MME %s not connected", destHost)
	}
	destRealm := ""
	if sub.ServingMMERealm != nil {
		destRealm = *sub.ServingMMERealm
	}

	sid := fmt.Sprintf("%s;%d;idr", h.originHost, time.Now().UnixNano())
	msg := diam.NewRequest(cmdIDR, AppIDS6a, nil)
	msg.Header.CommandFlags |= diam.ProxiableFlag
	msg.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	msg.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	msg.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(h.originHost))
	msg.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(h.originRealm))
	msg.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(destHost))
	msg.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(destRealm))
	msg.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	msg.NewAVP(avp.SubscriptionData, avp.Mbit|avp.Vbit, Vendor3GPP, &diam.GroupedAVP{})
	msg.NewAVP(avpIDRFlags, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Unsigned32(IDRFlagPCSCFRestorationRequest))
	if _, err := msg.WriteTo(conn); err != nil {
		return err
	}
	h.log.Info("s6a: P-CSCF restoration IDR sent", zap.String("imsi", imsi), zap.String("mme", destHost))
	return nil
}
