package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
	pgstore "github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

// A changed AUC record counts for the next authentication, whoever changes it:
// the API, or another GeoRed node through the store.
func TestAUCChangeCountsAtOnce(t *testing.T) {
	const imsi, other = "001010000000001", "001010000000002"
	s := newTestServer(t)
	store := pgstore.New(s.db, 2)
	s.WithCache(store)
	ctx := context.Background()
	zero, one, two := strings.Repeat("0", 32), strings.Repeat("1", 32), strings.Repeat("2", 32)
	mustCreate(t, s.db, &models.AUC{Ki: zero, OPc: zero, AMF: "8000", IMSI: ptr(imsi)})

	// ki reads through the cache, as an authentication does; so it is filled
	// before each change.
	want := func(what, imsi, ki string) {
		t.Helper()
		auc, err := store.GetAUCByIMSI(ctx, imsi)
		if ki == "" {
			if !errors.Is(err, repository.ErrNotFound) {
				t.Errorf("%s: %s is still there", what, imsi)
			}
		} else if err != nil || auc.Ki != ki {
			t.Errorf("%s: old values for %s, %v", what, imsi, err)
		}
	}
	update := func(b AUCUpdateBody) {
		t.Helper()
		if _, err := s.updateAUC(ctx, &AUCUpdateInput{ID: 1, Body: &b}); err != nil {
			t.Fatal(err)
		}
	}
	want("start", imsi, zero)
	update(AUCUpdateBody{Ki: ptr(one)})
	want("API, new Ki", imsi, one)
	update(AUCUpdateBody{IMSI: ptr(other)})
	want("API, new IMSI", imsi, "")
	want("API, new IMSI", other, one)
	if err := store.UpsertAUC(ctx, &models.AUC{AUCID: 1, Ki: two, OPc: zero, AMF: "8000", IMSI: ptr(imsi)}); err != nil {
		t.Fatal(err)
	}
	want("GeoRed", imsi, two)
	want("GeoRed", other, "")
	if _, err := s.deleteAUC(ctx, &AUCIDInput{ID: 1}); err != nil {
		t.Fatal(err)
	}
	want("API, deleted", imsi, "")

	mustCreate(t, s.db, &models.AUC{AUCID: 1, Ki: one, OPc: zero, AMF: "8000", IMSI: ptr(imsi)})
	want("again", imsi, one)
	if err := store.DeleteAUCByID(ctx, 1); err != nil {
		t.Fatal(err)
	}
	want("GeoRed, deleted", imsi, "")

	mustCreate(t, s.db, &models.AUC{AUCID: 1, Ki: one, OPc: zero, AMF: "8000", IMSI: ptr(imsi)})
	want("before the restore", imsi, one)
	doc, _ := json.Marshal(BackupDocument{Version: backupVersion, AUCs: []models.AUC{{AUCID: 1, Ki: two, OPc: zero, AMF: "8000", IMSI: ptr(imsi)}}})
	r := chi.NewRouter()
	registerBackupRoutes(s, humachi.New(r, huma.DefaultConfig("test", "1")))
	req := httptest.NewRequest("POST", "/oam/restore", strings.NewReader(string(doc)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("restore: %d %s", rec.Code, rec.Body)
	}
	want("restore", imsi, two)
}
