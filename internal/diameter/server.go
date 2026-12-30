package diameter

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/avputil"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/basedict"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/cx"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/gx"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/rx"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/s13"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/s6a"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/s6c"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/sh"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/slh"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/swx"
	"github.com/svinson1121/vectorcore-hss/internal/diameter/zh"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/metrics"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	"github.com/svinson1121/vectorcore-hss/internal/taccache"
)

const (
	vendor3GPP      = uint32(10415)
	appIDS6a        = uint32(16777251)
	diamProductName = "VectorCore HSS"

	// admissionAcquireTimeout bounds how long a handler waits for an
	// admission-control slot before failing fast with DIAMETER_TOO_BUSY.
	// Kept comfortably under the 5s per-handler DB context timeout so a
	// rejected request returns quickly rather than adding queueing delay on
	// top of it.
	admissionAcquireTimeout = 3 * time.Second
)

type Server struct {
	cfg   *config.Config
	store repository.Repository
	log   *zap.Logger
	sm    *sm.StateMachine
	s6a   *s6a.Handlers
	s13   *s13.Handlers
	cxH   *cx.Handlers
	shH   *sh.Handlers
	gxH   *gx.Handlers
	s6cH  *s6c.Handlers
	swxH  *swx.Handlers
	rxH   *rx.Handlers
	zhH   *zh.Handlers
	ct    *ConnTracker
	pt    *PeerTracker
}

// tooBusyAnswer builds a DIAMETER_TOO_BUSY (3004) answer for a request that
// couldn't get an admission-control slot in time. Session-Id is best-effort:
// if the request can't be unmarshalled it's sent empty, which is still a
// valid (if less useful) answer.
func tooBusyAnswer(msg *diam.Message, originHost, originRealm string) *diam.Message {
	var hdr struct {
		SessionID datatype.UTF8String `avp:"Session-Id"`
	}
	_ = msg.Unmarshal(&hdr)
	return avputil.ConstructBaseFailureAnswer(msg, hdr.SessionID, originHost, originRealm, diam.TooBusy)
}

// writeAnswer sends ans; a panic while encoding it is returned as a
// *avputil.PanicError.
func writeAnswer(conn diam.Conn, ans *diam.Message) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = avputil.NewPanicError(v)
		}
	}()
	_, err = ans.WriteTo(conn)
	return err
}

// Peers returns the peer tracker so callers (e.g. the API layer) can list
// directly connected Diameter peers.
func (s *Server) Peers() *PeerTracker { return s.pt }

// CxHandlers returns the Cx handlers (HSS-initiated RTR/PPR).
func (s *Server) CxHandlers() *cx.Handlers { return s.cxH }

// ShHandlers returns the Sh handlers (repository data changed in the API,
// with its Sh-Notif).
func (s *Server) ShHandlers() *sh.Handlers { return s.shH }

// GxSessionTerminated aborts the Rx sessions bound to a Gx session that
// ended elsewhere: a CCR-T handled by a GeoRed peer (PCRF-5). TS 29.214
// §4.4.6.1: "When an IP-CAN session is terminated, the PCRF shall inform the
// AF about the IP-CAN session termination by sending an ASR".
func (s *Server) GxSessionTerminated(gxSessionID string) { s.rxH.GxSessionTerminated(gxSessionID) }

// S6aHandlers returns the S6a handler set, e.g. so the API layer can read
// the recent auth failure ring buffer.
func (s *Server) S6aHandlers() *s6a.Handlers { return s.s6a }

// WithTAC attaches a TAC cache to the S13 handler so device make/model is
// written into EIR history at check time.
func (s *Server) WithTAC(c *taccache.Cache) *Server {
	s.s13.WithTAC(c)
	return s
}

// WithGeored wires a GeoRed publisher into the Diameter handlers that emit
// replication events (S6a AIR/ULR, Cx SAR, Gx CCR).
func (s *Server) WithGeored(pub geored.TypedPublisher) *Server {
	s.s6a.WithGeored(pub)
	s.cxH.WithGeored(pub)
	s.gxH.WithGeored(pub)
	s.swxH.WithGeored(pub)
	s.zhH.WithGeored(pub)
	s.shH.WithGeored(pub)
	return s
}

func NewServer(cfg *config.Config, store repository.Repository, log *zap.Logger) (*Server, error) {
	if err := basedict.Load(); err != nil {
		return nil, err
	}
	if err := s13.LoadDict(); err != nil {
		return nil, err
	}
	if err := cx.LoadDict(); err != nil {
		return nil, err
	}
	if err := sh.LoadDict(); err != nil {
		return nil, err
	}
	if err := swx.LoadDict(); err != nil {
		return nil, err
	}
	if err := gx.LoadDict(); err != nil {
		return nil, err
	}
	if err := rx.LoadDict(); err != nil {
		return nil, err
	}
	if err := slh.LoadDict(); err != nil {
		return nil, err
	}
	if err := zh.LoadDict(); err != nil {
		return nil, err
	}
	if err := s6c.LoadDict(); err != nil {
		return nil, err
	}
	if err := s6c.LoadMSISDNSupplement(); err != nil {
		return nil, err
	}

	settings := &sm.Settings{
		OriginHost:       datatype.DiameterIdentity(cfg.HSS.OriginHost),
		OriginRealm:      datatype.DiameterIdentity(cfg.HSS.OriginRealm),
		VendorID:         datatype.Unsigned32(vendor3GPP),
		ProductName:      datatype.UTF8String(diamProductName),
		OriginStateID:    datatype.Unsigned32(uint32(time.Now().Unix())),
		FirmwareRevision: 1,
	}
	machine := sm.New(settings)

	// Configure outbound client capabilities (used for DWR)
	_ = &sm.Client{
		Dict:               dict.Default,
		Handler:            machine,
		MaxRetransmits:     3,
		RetransmitInterval: time.Second,
		EnableWatchdog:     true,
		WatchdogInterval:   time.Duration(cfg.HSS.DWRInterval) * time.Second,
		SupportedVendorID: []*diam.AVP{
			diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(vendor3GPP)),
		},
		VendorSpecificApplicationID: []*diam.AVP{
			diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(appIDS6a)),
					diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor3GPP)),
				},
			}),
		},
	}

	// Connection tracker: maps peer OriginHost → active diam.Conn
	ct := newConnTracker(log, cfg.HSS.RoutePeers)

	s6aH := s6a.NewHandlers(cfg, store, log, ct)
	s13H := s13.NewHandlers(cfg, store, log)
	cxH := cx.NewHandlers(cfg, store, log, ct)
	cxH.WithPCSCFRestorer(s6aH) // TS 23.380 §5.4.2.1 step 5
	gxH := gx.NewHandlers(cfg, store, log, ct)
	s6cH := s6c.NewHandlers(cfg, store, log, ct)
	s6aH.WithOnRegister(s6cH.SendALSCForIMSI)
	s6aH.WithOnSubscriberReady(func(imsi string, trigger s6a.AlertTrigger, maximumUEAvailabilityTime *time.Time) {
		switch trigger {
		case s6a.AlertTriggerUserAvailable:
			s6cH.SendALRForIMSIWithMaximumAvailability(imsi, s6c.AlertTriggerUserAvailable, maximumUEAvailabilityTime)
		case s6a.AlertTriggerMemoryAvailable:
			s6cH.SendALRForIMSIWithMaximumAvailability(imsi, s6c.AlertTriggerMemoryAvailable, maximumUEAvailabilityTime)
		}
	})
	pt := newPeerTracker()
	s := &Server{cfg: cfg, store: store, log: log, sm: machine, s6a: s6aH, s13: s13H, cxH: cxH, gxH: gxH, s6cH: s6cH, ct: ct, pt: pt}

	h := s6aH
	shH := sh.NewHandlers(cfg, store, log, ct)
	s.shH = shH
	{
		// TS 29.328 §6.2: a realm no longer in ShAuthorizedRealms loses its
		// subscriptions (operator, Q74 revised).
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		shH.RemoveUnauthorizedSubscriptions(ctx)
		cancel()
	}
	swxH := swx.NewHandlers(cfg, store, log, ct)
	// A PGW learned on non-3GPP access (SWx PGW_UPDATE) is pushed to the
	// serving MME by IDR so an LTE handover attach finds it.
	swxH.WithOnPGWIdentityChanged(s6aH.SendIDR)
	// A PGW learned on 3GPP access (S6a NOR) is pushed to the serving AAA by
	// SWx PPR so a non-3GPP attach/handover finds it.
	s6aH.WithOnPGWIdentityChanged(swxH.SendPPRForIMSI)
	s.swxH = swxH
	rxH := rx.NewHandlers(cfg, store, log, ct)
	s.rxH = rxH
	gxH.OnSessionTerminated(rxH.GxSessionTerminated)
	// CCR-U Charging-Rule-Reports: Rx informs the AF (TS 29.214 §4.4.6.2).
	gxH.OnRuleReport(rxH.GxRuleReport)
	gxH.OnAccessReport(rxH.GxAccessReport)
	// Rx ASA: answer to a PCRF-initiated ASR (TS 29.214 §5.6.8).
	machine.HandleIdx(diam.CommandIndex{AppID: rx.AppIDRx, Code: 274, Request: false}, diam.HandlerFunc(rxH.HandleAnswer))
	// Rx RAA: answer to a PCRF-initiated RAR (TS 29.214 §5.6.4). Gx RAA:
	// answer to the RAR that installs an AF session's rules, read for its
	// Charging-Rule-Reports (TS 29.212 §4.5.12).
	machine.HandleIdx(diam.CommandIndex{AppID: rx.AppIDRx, Code: 258, Request: false}, diam.HandlerFunc(rxH.HandleAnswer))
	machine.HandleIdx(diam.CommandIndex{AppID: gx.AppIDGx, Code: 258, Request: false}, diam.HandlerFunc(rxH.HandleAnswer))
	slhH := slh.NewHandlers(cfg, store, log)
	zhH := zh.NewHandlers(cfg, store, log)
	s.zhH = zhH
	// Admission control: bounds how many S6a and Gx handler executions may
	// run concurrently, independent of each other. This is what prevents a
	// burst of S6a AIR/ULR requests (e.g. from a mass eNB/MME reconnect)
	// from starving the shared database pool badly enough that a concurrent
	// Gx CCR-I times out — see admission.go for details.
	s6aSem := newAdmission("s6a", cfg.Admission.S6aMaxConcurrent)
	gxSem := newAdmission("gx", cfg.Admission.GxMaxConcurrent)

	wrap := func(name string, fn func(diam.Conn, *diam.Message) (*diam.Message, error)) diam.HandlerFunc {
		return func(conn diam.Conn, msg *diam.Message) {
			start := time.Now()
			ans, err := avputil.CallHandler(conn, msg, cfg.HSS.OriginHost, cfg.HSS.OriginRealm, func(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
				// Track the peer by its OriginHost so CLR can find it later.
				var hdr struct {
					OriginHost datatype.DiameterIdentity `avp:"Origin-Host"`
				}
				if msg.Unmarshal(&hdr) == nil && hdr.OriginHost != "" {
					ct.Set(string(hdr.OriginHost), conn)
				}
				log.Info("diameter: recv", zap.String("cmd", name), zap.String("transport", conn.RemoteAddr().Network()), zap.String("peer", conn.RemoteAddr().String()))
				return fn(conn, msg)
			})

			result := "success"
			if err != nil {
				result = "error"
				log.Error("diameter: handler error", zap.String("cmd", name), zap.Error(err))
			}
			metrics.DiameterRequestsTotal.WithLabelValues(name, result).Inc()
			metrics.DiameterRequestDuration.WithLabelValues(name).Observe(time.Since(start).Seconds())

			if ans == nil {
				return
			}
			avputil.AddProxyInfo(msg, ans) // RFC 6733 §6.2
			err = writeAnswer(conn, ans)
			var pe *avputil.PanicError
			if errors.As(err, &pe) {
				// The answer could not be encoded, so nothing was sent yet.
				log.Error("diameter: answer encoding failed", zap.String("cmd", name), zap.Error(err))
				err = writeAnswer(conn, avputil.UnableToComplyAnswer(msg, cfg.HSS.OriginHost, cfg.HSS.OriginRealm))
			}
			if err != nil {
				log.Error("diameter: write failed", zap.String("cmd", name), zap.Error(err))
			}
		}
	}

	// wrapAdmit gates fn behind sem before running it through wrap. If no
	// slot is free within admissionAcquireTimeout, it fails fast with
	// DIAMETER_TOO_BUSY (3004) instead of letting the request queue
	// indefinitely for a database connection that may not free up in time.
	wrapAdmit := func(name string, sem *admission, fn func(diam.Conn, *diam.Message) (*diam.Message, error)) diam.HandlerFunc {
		return wrap(name, func(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
			ctx, cancel := context.WithTimeout(context.Background(), admissionAcquireTimeout)
			defer cancel()
			if !sem.acquire(ctx) {
				metrics.AdmissionRejectedTotal.WithLabelValues(sem.name).Inc()
				log.Warn("diameter: admission rejected (too busy)", zap.String("cmd", name), zap.String("app", sem.name))
				return tooBusyAnswer(msg, cfg.HSS.OriginHost, cfg.HSS.OriginRealm), nil
			}
			defer sem.release()
			return fn(conn, msg)
		})
	}

	machine.HandleFunc(diam.AIR, wrapAdmit("AIR", s6aSem, h.AIR))
	machine.HandleFunc(diam.ULR, wrapAdmit("ULR", s6aSem, h.ULR))
	machine.HandleFunc(diam.PUR, wrapAdmit("PUR", s6aSem, h.PUR))
	machine.HandleFunc("ECR", wrap("ECR", s13H.ECR))
	machine.HandleFunc("UAR", wrap("UAR", cxH.UAR))
	machine.HandleFunc("SAR", wrap("SAR", func(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
		if msg.Header.ApplicationID == swx.AppIDSWx {
			return swxH.SAR(conn, msg)
		}
		return cxH.SAR(conn, msg)
	}))
	machine.HandleFunc("LIR", wrap("LIR", cxH.LIR))
	machine.HandleFunc("MAR", wrap("MAR", func(conn diam.Conn, msg *diam.Message) (*diam.Message, error) {
		if msg.Header.ApplicationID == swx.AppIDSWx {
			return swxH.MAR(conn, msg)
		}
		if msg.Header.ApplicationID == zh.AppIDZh {
			return zhH.MAR(conn, msg)
		}
		return cxH.MAR(conn, msg)
	}))
	// Cx RTA/PPA: answers to HSS-initiated RTR/PPR (TS 29.229 §6.1.10, §6.1.12).
	machine.HandleIdx(diam.CommandIndex{AppID: cx.AppIDCx, Code: 304, Request: false}, diam.HandlerFunc(cxH.HandleAnswer))
	machine.HandleIdx(diam.CommandIndex{AppID: cx.AppIDCx, Code: 305, Request: false}, diam.HandlerFunc(cxH.HandleAnswer))
	machine.HandleIdx(diam.CommandIndex{AppID: swx.AppIDSWx, Code: 304, Request: true}, diam.HandlerFunc(wrap("SWx-RTR", swxH.UnsupportedRequest)))
	machine.HandleIdx(diam.CommandIndex{AppID: swx.AppIDSWx, Code: 304, Request: false}, diam.HandlerFunc(func(conn diam.Conn, msg *diam.Message) {
		swxH.RTA(conn, msg)
	}))
	machine.HandleIdx(diam.CommandIndex{AppID: swx.AppIDSWx, Code: 305, Request: true}, diam.HandlerFunc(wrap("SWx-PPR", swxH.UnsupportedRequest)))
	machine.HandleIdx(diam.CommandIndex{AppID: swx.AppIDSWx, Code: 305, Request: false}, diam.HandlerFunc(func(conn diam.Conn, msg *diam.Message) {
		swxH.PPA(conn, msg)
	}))
	machine.HandleFunc("UDR", wrap("UDR", shH.UDR))
	// Sh Profile-Update (TS 29.329 §6.1.3) by command index: go-diameter's
	// "PUR" is S6a Purge-UE (321).
	machine.HandleIdx(diam.CommandIndex{AppID: sh.AppIDSh, Code: sh.CmdProfileUpdate, Request: true}, diam.HandlerFunc(wrap("Sh-PUR", shH.PUR)))
	// Sh Subscribe-Notifications (TS 29.329 §6.1.5), by command index as PUR.
	machine.HandleIdx(diam.CommandIndex{AppID: sh.AppIDSh, Code: sh.CmdSubscribeNotifications, Request: true}, diam.HandlerFunc(wrap("Sh-SNR", shH.SNR)))
	machine.HandleFunc("PNA", func(conn diam.Conn, msg *diam.Message) {
		shH.PNA(conn, msg)
	})
	machine.HandleFunc("CCR", wrapAdmit("CCR", gxSem, gxH.CCR))
	machine.HandleFunc("AAR", wrap("AAR", rxH.AAR))
	machine.HandleFunc("STR", wrap("STR", rxH.STR))
	// LRR is go-diameter's dispatch alias; TS 29.173 names this RIR/RIA.
	machine.HandleFunc("LRR", wrap("RIR", slhH.LRR))
	machine.HandleFunc("NOR", wrapAdmit("NOR", s6aSem, h.NOR))
	machine.HandleFunc("SIR", wrap("SRI-SM", s6cH.SRISR))
	machine.HandleFunc("RDR", wrap("RSDS", s6cH.RDSMR))

	// "ASA" is the library's local dispatch alias for the answer to command
	// 8388648. Internally we treat this as ALA per TS 29.338 naming.
	machine.HandleFunc("ASA", func(conn diam.Conn, msg *diam.Message) {
		s6cH.ALA(conn, msg)
	})

	// CLA — Cancel-Location-Answer. The HSS originates CLR;
	// this handler receives the MME's CLA reply and logs the result.
	machine.HandleFunc("CLA", func(conn diam.Conn, msg *diam.Message) {
		var cla struct {
			OriginHost datatype.DiameterIdentity `avp:"Origin-Host"`
			ResultCode datatype.Unsigned32       `avp:"Result-Code"`
		}
		_ = msg.Unmarshal(&cla)
		log.Info("diameter: CLA received",
			zap.String("peer", conn.RemoteAddr().String()),
			zap.String("origin_host", string(cla.OriginHost)),
			zap.Uint32("result_code", uint32(cla.ResultCode)),
		)
	})

	// DPR — Disconnect-Peer-Request. The state machine does not handle this
	// automatically; we must send a DPA or the peer will not disconnect cleanly.
	machine.HandleFunc("DPR", func(conn diam.Conn, msg *diam.Message) {
		var req struct {
			OriginHost  datatype.DiameterIdentity `avp:"Origin-Host"`
			OriginRealm datatype.DiameterIdentity `avp:"Origin-Realm"`
		}
		_ = msg.Unmarshal(&req)
		log.Info("diameter: peer disconnecting (DPR)",
			zap.String("transport", conn.RemoteAddr().Network()),
			zap.String("peer", conn.RemoteAddr().String()),
			zap.String("origin_host", string(req.OriginHost)),
		)
		ans := msg.Answer(diam.Success)
		ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.HSS.OriginHost))
		ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.HSS.OriginRealm))
		if _, err := ans.WriteTo(conn); err != nil {
			log.Error("diameter: DPA write failed", zap.Error(err))
		}
	})

	// RAA — Re-Auth-Answer (cmd 258) of an application other than Rx and Gx
	// (those are routed to the Rx handlers above): logged only.
	machine.HandleFunc("RAA", func(conn diam.Conn, msg *diam.Message) {
		log.Debug("diameter: RAA received", zap.String("peer", conn.RemoteAddr().String()))
	})

	machine.HandleFunc("ALL", func(conn diam.Conn, msg *diam.Message) {
		log.Warn("diameter: unhandled",
			zap.Uint32("cmd", uint32(msg.Header.CommandCode)),
			zap.String("peer", conn.RemoteAddr().String()),
		)
	})

	// Log peer connections as they complete the CER/CEA handshake.
	// smpeer.Metadata carries the peer's Origin-Host, Origin-Realm, and
	// advertised application IDs extracted from the CER.
	go func() {
		for conn := range machine.HandshakeNotify() {
			remoteAddr := conn.RemoteAddr().String()
			transport := conn.RemoteAddr().Network()
			fields := []zap.Field{
				zap.String("transport", transport),
				zap.String("peer", remoteAddr),
			}
			peer := ConnectedPeer{
				RemoteAddr: remoteAddr,
				Transport:  transport,
			}
			if meta, ok := smpeer.FromContext(conn.Context()); ok {
				fields = append(fields,
					zap.String("origin_host", string(meta.OriginHost)),
					zap.String("origin_realm", string(meta.OriginRealm)),
					zap.Uint32s("apps", meta.Applications),
				)
				peer.OriginHost = string(meta.OriginHost)
				peer.OriginRealm = string(meta.OriginRealm)
				// Make a directly connected peer reachable for HSS-initiated
				// requests (ALR, CLR, RAR, ...) as soon as CER/CEA completes,
				// without waiting for it to send its first request.
				// A peer advertising the Relay Application-Id (a DRA) is also
				// the fallback route for destinations with no tracked
				// connection; see ConnTracker.GetConn.
				if meta.OriginHost != "" {
					if slices.Contains(meta.Applications, appIDRelay) {
						ct.SetRelay(string(meta.OriginHost), conn)
						fields = append(fields, zap.Bool("relay", true))
					} else {
						ct.Set(string(meta.OriginHost), conn)
					}
				}
			}
			pt.add(peer)
			log.Info("diameter: peer connected", fields...)

			// Remove from trackers and log when the peer disconnects.
			if cn, ok := conn.(diam.CloseNotifier); ok {
				go func(conn diam.Conn, addr string, fields []zap.Field) {
					<-cn.CloseNotify()
					pt.remove(addr)
					removed := ct.DeleteConn(conn)
					log.Info("diameter: peer disconnected",
						append(fields, zap.Strings("untracked_hosts", removed))...)
				}(conn, remoteAddr, fields)
			}
		}
	}()

	// Drain the state machine error channel so read/parse errors are visible.
	// Without this, all readMessage() and dispatch errors are silently dropped.
	go func() {
		for er := range machine.ErrorReports() {
			if er.Conn != nil {
				log.Error("diameter: connection error",
					zap.Stringer("peer", er.Conn.RemoteAddr()),
					zap.Error(er.Error),
				)
			} else {
				log.Error("diameter: error", zap.Error(er.Error))
			}
		}
	}()

	return s, nil
}

// SendCLRByIMSI looks up the subscriber's serving MME and sends a
// Cancel-Location-Request with Cancellation-Type = SUBSCRIPTION_WITHDRAWAL.
func (s *Server) SendCLRByIMSI(ctx context.Context, imsi string) error {
	return s.s6a.SendCLRByIMSI(ctx, imsi, s6a.CancellationTypeSubscriptionWithdrawal)
}

// SendIDRByIMSI pushes updated subscriber data to the serving MME.
func (s *Server) SendIDRByIMSI(_ context.Context, imsi string) error {
	s.s6a.SendIDR(imsi)
	return nil
}

// SendPPRByIMSI pushes the subscriber's Non-3GPP-User-Data to the serving
// 3GPP AAA Server (SWx PPR); a no-op when no AAA is serving the subscriber.
func (s *Server) SendPPRByIMSI(_ context.Context, imsi string) error {
	s.swxH.SendPPRForIMSI(imsi)
	return nil
}

// Start launches the Diameter listeners. TCP is always started; SCTP is
// started alongside it when hss.EnableSCTP is true in config.
// Both listeners share the same StateMachine (handler set).
// Returns the first fatal error from either listener.
func (s *Server) Start() error {
	addr := net.JoinHostPort(s.cfg.HSS.BindAddress, strconv.Itoa(s.cfg.HSS.BindPort))
	dscp := s.cfg.HSS.DiameterDSCP

	errCh := make(chan error, 2)

	if secs := s.cfg.S6c.AlertRetryInterval; secs > 0 {
		go s.s6cH.RunAlertRetry(context.Background(),
			time.Duration(secs)*time.Second,
			time.Duration(s.cfg.S6c.AlertRetryMaxInterval)*time.Second)
	}

	// TCP listener (always on)
	go func() {
		errCh <- s.serveNetwork("tcp", addr, dscp)
	}()

	// SCTP listener (optional — requires kernel SCTP module)
	if s.cfg.HSS.EnableSCTP {
		go func() {
			if err := s.serveNetwork("sctp", addr, dscp); err != nil {
				s.log.Error("diameter: SCTP listener failed — is the SCTP kernel module loaded?",
					zap.Error(err))
				errCh <- err
			}
		}()
	}

	// Block until either listener dies.
	return <-errCh
}

func (s *Server) serveNetwork(network, addr string, dscp int) error {
	fields := []zap.Field{zap.String("addr", addr)}
	if dscp > 0 {
		fields = append(fields, zap.Int("dscp", dscp), zap.Int("tos", dscpToTOS(dscp)))
	}
	s.log.Info("diameter: "+network+" listening", fields...)

	ln, err := diam.MultistreamListen(network, addr)
	if err != nil {
		return err
	}
	if dscp > 0 {
		if err := applyDiameterDSCPToSocket(ln, dscp); err != nil {
			s.log.Warn("diameter: failed to apply DSCP marking to listener",
				zap.String("transport", network),
				zap.String("addr", addr),
				zap.Int("dscp", dscp),
				zap.Error(err),
			)
		}
	}
	ln = connAddrListener{Listener: ln, log: s.log}
	ln = maybeWrapDSCPListener(ln, dscp, s.log)
	srv := &diam.Server{Network: network, Addr: addr, Handler: s.handler(), Dict: dict.Default}
	return srv.Serve(ln)
}

// handler returns the diam.Handler the listeners serve.
func (s *Server) handler() diam.Handler {
	return closeNotifyArmingHandler{StateMachine: s.sm, log: s.log}
}

// closeNotifyArmingHandler arms each connection's close notification from the
// connection's own serve goroutine, before the state machine sees the message.
//
// In go-diameter v4.0.4 a TCP conn's CloseNotify() only prepares a pipe-copy
// watcher; it is started on the conn's *next* Read. The HandshakeNotify
// goroutine in NewServer calls CloseNotify() asynchronously, usually after the
// serve loop is already blocked in that Read, so the watcher only starts once
// the peer sends another message. If the peer disconnects first, the serve
// loop sees EOF directly and exits without firing CloseNotify, leaving the
// peer in the connection and peer trackers forever. Arming here — on CER, in
// the serve goroutine — guarantees the watcher is running for the next Read.
//
// Embedding *sm.StateMachine keeps Error/ErrorReports, so diam.Server still
// finds the ErrorReporter and read errors keep reaching the drain goroutine.
type closeNotifyArmingHandler struct {
	*sm.StateMachine
	log *zap.Logger
}

func (h closeNotifyArmingHandler) ServeDIAM(conn diam.Conn, msg *diam.Message) {
	// A panic while handling an answer (CLA, PNA, RAA, ...) costs only that
	// answer, not the connection. Application requests are recovered in wrap,
	// which answers them; a panic in the base protocol requests (CER, DWR,
	// DPR) is left to go-diameter, which closes the connection.
	if msg.Header.CommandFlags&diam.RequestFlag == 0 {
		defer func() {
			if v := recover(); v != nil {
				h.log.Error("diameter: answer handler failed",
					zap.Uint32("cmd", msg.Header.CommandCode), zap.Error(avputil.NewPanicError(v)))
			}
		}()
	}
	if cn, ok := conn.(diam.CloseNotifier); ok {
		cn.CloseNotify()
	}
	h.StateMachine.ServeDIAM(conn, msg)
}
