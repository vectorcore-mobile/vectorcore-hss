package fivegc

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/peertracker"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// NF is a network function whose routes can be served by the shared listener.
type NF interface {
	MountRoutes(r *chi.Mux)
	StartNRFRegistration()
	Deregister(ctx context.Context)
	UsePeerTrackers(pt, fpt *peertracker.Tracker)
}

// Listener is the address and TLS setup the NFs share.
type Listener struct {
	BindAddress string
	BindPort    int
	TLSCertFile string
	TLSKeyFile  string
	// TLSClientCAFile, if set, makes the other NFs show a certificate.
	TLSClientCAFile string
	SCPAddress      string
}

// Server serves any combination of NFs on one SBI listener.
type Server struct {
	Listener
	log *zap.Logger
	nfs []NF
	pt  *peertracker.Tracker
	fpt *peertracker.Tracker
}

func New(l Listener, log *zap.Logger, nfs ...NF) *Server {
	s := &Server{
		Listener: l,
		log:      log,
		nfs:      nfs,
		pt:       peertracker.New(),
		fpt:      peertracker.NewWithMaxAge(2 * time.Minute),
	}
	for _, nf := range nfs {
		nf.UsePeerTrackers(s.pt, s.fpt)
	}
	return s
}

// UseShared reports whether the enabled NFs are served by the shared listener.
// The AUSF has no listener of its own. A UDM or a PCF without an AUSF is
// shared only with the other one, and only when both use the same address.
func UseShared(udmCfg config.UDMConfig, pcfCfg config.PCFConfig, ausfCfg config.AUSFConfig) bool {
	return ausfCfg.Enabled || udmCfg.Enabled && pcfCfg.Enabled && Compatible(udmCfg, pcfCfg)
}

func Compatible(udmCfg config.UDMConfig, pcfCfg config.PCFConfig) bool {
	return udmCfg.BindAddress == pcfCfg.BindAddress &&
		udmCfg.BindPort == pcfCfg.BindPort &&
		udmCfg.TLSCertFile == pcfCfg.TLSCertFile &&
		udmCfg.TLSKeyFile == pcfCfg.TLSKeyFile &&
		udmCfg.TLSClientCAFile == pcfCfg.TLSClientCAFile
}

// Peers returns the peers connected to the shared listener.
func (s *Server) Peers() *peertracker.Tracker { return s.pt }

// ForwardedPeers returns the peers behind an SCP.
func (s *Server) ForwardedPeers() *peertracker.Tracker { return s.fpt }

func (s *Server) router() *chi.Mux {
	r := chi.NewRouter()
	for _, nf := range s.nfs {
		nf.MountRoutes(r)
	}
	// The UDM and the PCF mount their own /health.
	if !r.Match(chi.NewRouteContext(), http.MethodGet, "/health") {
		r.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"status":"ok"}`))
		})
	}
	return r
}

func (s *Server) Start() error {
	r := s.router()

	addr := net.JoinHostPort(s.BindAddress, fmt.Sprintf("%d", s.BindPort))
	s.log.Info("5gc: shared SBI listening", zap.String("addr", addr))

	// Before the registration: with a bad file we do not start.
	var tlsConfig *tls.Config
	if s.TLSCertFile != "" && s.TLSKeyFile != "" {
		var err error
		if tlsConfig, err = sbi.ServerTLS(s.TLSCertFile, s.TLSKeyFile, s.TLSClientCAFile); err != nil {
			return fmt.Errorf("5gc: %w", err)
		}
	}

	for _, nf := range s.nfs {
		go nf.StartNRFRegistration()
	}

	if tlsConfig != nil {
		srv := &http.Server{
			Addr:      addr,
			Handler:   sbi.InboundMetadataMiddleware(s.fpt, "https/h2")(r),
			TLSConfig: tlsConfig,
			ConnState: s.connState("https/h2"),
		}
		http2.ConfigureServer(srv, nil)
		return srv.ListenAndServeTLS("", "")
	}

	srv := &http.Server{
		Addr:      addr,
		Handler:   h2c.NewHandler(sbi.InboundMetadataMiddleware(s.fpt, "h2c")(r), &http2.Server{}),
		ConnState: s.connState("h2c"),
	}
	return srv.ListenAndServe()
}

func (s *Server) connState(transport string) func(net.Conn, http.ConnState) {
	return func(conn net.Conn, state http.ConnState) {
		remote := conn.RemoteAddr().String()
		switch state {
		case http.StateNew, http.StateActive, http.StateIdle:
			s.pt.Add(peertracker.Peer{
				Name:       sbi.PeerDisplayName(remote, s.SCPAddress),
				RemoteAddr: remote,
				Transport:  transport,
			})
		case http.StateHijacked, http.StateClosed:
			s.pt.Remove(remote)
		}
	}
}

// Deregister removes the NFs from the NRF, all at the same time. It takes no
// longer than the timeout, so an NRF that is down does not hold up a shutdown.
func Deregister(timeout time.Duration, nfs ...NF) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, nf := range nfs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nf.Deregister(ctx)
		}()
	}
	wg.Wait()
}
