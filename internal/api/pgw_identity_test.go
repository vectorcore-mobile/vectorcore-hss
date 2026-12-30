package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

type pushRecorder struct{ ch chan string }

func (r *pushRecorder) SendIDRByIMSI(_ context.Context, imsi string) error {
	r.ch <- "idr:" + imsi
	return nil
}
func (r *pushRecorder) SendPPRByIMSI(_ context.Context, imsi string) error {
	r.ch <- "ppr:" + imsi
	return nil
}

func seedPGWIdentities(t *testing.T, s *Server) {
	t.Helper()
	mustCreate(t, s.db, &models.Subscriber{SubscriberID: 1, IMSI: "311435300070599", DefaultAPN: 1, APNList: "1"})
	mustCreate(t, s.db, &models.Subscriber{SubscriberID: 2, IMSI: "311435300070600", DefaultAPN: 1, APNList: "1"})
	for _, p := range []models.PGWIdentity{
		{SubscriberID: 1, APN: "ims", MIPHomeAgentHost: strp("pgw1.epc.example.org"), MIPHomeAgentRealm: strp("epc.example.org"), Source: models.PGWIdentitySourceSWxPGWUpdate},
		{SubscriberID: 1, APN: "internet", MIPHomeAgentIPv4: strp("10.0.0.1"), Source: models.PGWIdentitySourceS6aNOR},
		{SubscriberID: 2, APN: "ims", MIPHomeAgentHost: strp("pgw2.epc.example.org"), Source: models.PGWIdentitySourceS6aNOR},
	} {
		p := p
		mustCreate(t, s.db, &p)
	}
}

func requireStatus(t *testing.T, err error, want int) {
	t.Helper()
	var se huma.StatusError
	if !errors.As(err, &se) || se.GetStatus() != want {
		t.Fatalf("err = %v, want HTTP %d", err, want)
	}
}

func TestListPGWIdentities(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)

	out, err := s.listPGWIdentities(context.Background(), nil)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(out.Body) != 3 {
		t.Fatalf("got %d, want 3: %+v", len(out.Body), out.Body)
	}
	first := out.Body[0]
	if first.IMSI != "311435300070599" || first.APN != "ims" || first.MIPHomeAgentHost == nil ||
		*first.MIPHomeAgentHost != "pgw1.epc.example.org" || first.Source != models.PGWIdentitySourceSWxPGWUpdate {
		t.Fatalf("first = %+v", first)
	}
}

func TestGetPGWIdentitiesByIMSI(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)
	ctx := context.Background()

	out, err := s.getPGWIdentitiesByIMSI(ctx, &PGWIdentityIMSIInput{IMSI: "311435300070599"})
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(out.Body) != 2 || out.Body[0].APN != "ims" || out.Body[1].APN != "internet" {
		t.Fatalf("got %+v", out.Body)
	}

	_, err = s.getPGWIdentitiesByIMSI(ctx, &PGWIdentityIMSIInput{IMSI: "001019999999999"})
	requireStatus(t, err, 404)

	// Known subscriber with nothing stored: empty list, not 404.
	mustCreate(t, s.db, &models.Subscriber{SubscriberID: 3, IMSI: "311435300070601", DefaultAPN: 1, APNList: "1"})
	out, err = s.getPGWIdentitiesByIMSI(ctx, &PGWIdentityIMSIInput{IMSI: "311435300070601"})
	if err != nil || out.Body == nil || len(out.Body) != 0 {
		t.Fatalf("got %+v err=%v, want empty list", out, err)
	}
}

func TestDeletePGWIdentity(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)
	rec := &pushRecorder{ch: make(chan string, 4)}
	s.WithIDR(rec).WithPPR(rec)
	ctx := WithAudit(context.Background())

	// Full APN form and different case resolve to the stored "ims".
	if _, err := s.deletePGWIdentity(ctx, &PGWIdentityDeleteInput{IMSI: "311435300070599", APN: "IMS.mnc435.mcc311.gprs"}); err != nil {
		t.Fatalf("delete: %v", err)
	}

	var left []models.PGWIdentity
	s.db.Order("subscriber_id, apn").Find(&left)
	if len(left) != 2 || left[0].APN != "internet" || left[1].SubscriberID != 2 {
		t.Fatalf("remaining = %+v, want subscriber 1 internet + subscriber 2 ims", left)
	}

	got := map[string]bool{}
	for i := 0; i < 2; i++ {
		select {
		case m := <-rec.ch:
			got[m] = true
		case <-time.After(time.Second):
			t.Fatalf("pushes = %v, want IDR and PPR", got)
		}
	}
	if !got["idr:311435300070599"] || !got["ppr:311435300070599"] {
		t.Fatalf("pushes = %v", got)
	}

	var logs []models.OperationLog
	s.db.Where("table_name = ? AND operation = ?", "pgw_identity", "delete").Find(&logs)
	if len(logs) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(logs))
	}
}

func TestDeletePGWIdentityNotFound(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)
	ctx := context.Background()

	_, err := s.deletePGWIdentity(ctx, &PGWIdentityDeleteInput{IMSI: "311435300070599", APN: "camera"})
	requireStatus(t, err, 404)
	_, err = s.deletePGWIdentity(ctx, &PGWIdentityDeleteInput{IMSI: "001019999999999", APN: "ims"})
	requireStatus(t, err, 404)
}

// TestPGWIdentityRoutes drives the endpoints through huma/chi, as Start()
// registers them, to check paths, methods and status codes.
func TestPGWIdentityRoutes(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)
	r := chi.NewRouter()
	s.registerRoutes(humachi.New(r, huma.DefaultConfig("test", "1")))

	for _, tc := range []struct {
		method, path string
		want         int
		body         string
	}{
		{http.MethodGet, "/oam/pgw_identity", 200, `"imsi":"311435300070600"`},
		{http.MethodGet, "/oam/pgw_identity/imsi/311435300070599", 200, `"mip_home_agent_host":"pgw1.epc.example.org"`},
		{http.MethodGet, "/oam/pgw_identity/imsi/001019999999999", 404, ""},
		{http.MethodDelete, "/oam/pgw_identity/imsi/311435300070599/apn/ims", 204, ""},
		{http.MethodDelete, "/oam/pgw_identity/imsi/311435300070599/apn/ims", 404, ""},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.body) {
			t.Fatalf("%s %s = %d %s, want %d containing %q", tc.method, tc.path, w.Code, w.Body.String(), tc.want, tc.body)
		}
	}
}

type georedRec struct{ del, puts, rekeys []string }

func (g *georedRec) Status() []geored.PeerStatus                     { return nil }
func (g *georedRec) TriggerResync(context.Context)                   {}
func (g *georedRec) TriggerResyncPeer(context.Context, string) error { return nil }
func (g *georedRec) PublishOAMPut(t geored.EventType, _ interface{}) {
	g.puts = append(g.puts, string(t))
}
func (g *georedRec) PublishOAMRekey(t geored.EventType, _ interface{}, prev string) {
	g.rekeys = append(g.rekeys, string(t)+"/"+prev)
}
func (g *georedRec) PublishOAMDel(geored.EventType, interface{}) {}
func (g *georedRec) PublishPGWIdentityDel(imsi, apn string)      { g.del = append(g.del, imsi+"/"+apn) }

func TestDeletePGWIdentityPublishesGeored(t *testing.T) {
	s := newTestServer(t)
	seedPGWIdentities(t, s)
	g := &georedRec{}
	s.WithGeored(g)
	if _, err := s.deletePGWIdentity(context.Background(), &PGWIdentityDeleteInput{IMSI: "311435300070599", APN: "IMS"}); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(g.del) != 1 || g.del[0] != "311435300070599/ims" {
		t.Fatalf("geored del = %v", g.del)
	}
}
