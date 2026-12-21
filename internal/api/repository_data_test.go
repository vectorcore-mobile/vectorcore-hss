package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/go-chi/chi/v5"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

type changeCall struct {
	id       int
	si       string
	expected int
	data     *string
}

type fakeShRepo struct {
	calls []changeCall
	err   error
	row   *models.ShRepositoryData
}

func (f *fakeShRepo) ChangeRepositoryData(_ context.Context, id int, si string, expected int, data *string) (*models.ShRepositoryData, error) {
	f.calls = append(f.calls, changeCall{id, si, expected, data})
	return f.row, f.err
}

func requireStatusDetail(t *testing.T, err error, status int, detail string) {
	t.Helper()
	var se huma.StatusError
	if !errors.As(err, &se) || se.GetStatus() != status || !strings.Contains(err.Error(), detail) {
		t.Fatalf("err %v, want %d containing %q", err, status, detail)
	}
}

func TestRepositoryDataRoutes(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	sub := models.IMSSubscriber{MSISDN: "15550100"}
	mustCreate(t, s.db, &sub)
	mustCreate(t, s.db, &models.ShRepositoryData{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "MMTEL-Services",
		SequenceNumber: 3, ServiceData: "<MMTelServices/>"})

	out, err := s.listIMSSubscriberRepositoryData(ctx, &IMSSubscriberIDInput{ID: sub.IMSSubscriberID})
	if err != nil || len(out.Body) != 1 || out.Body[0].SequenceNumber != 3 {
		t.Fatalf("list: %+v, %v", out, err)
	}
	_, err = s.listIMSSubscriberRepositoryData(ctx, &IMSSubscriberIDInput{ID: 999})
	requireStatusDetail(t, err, http.StatusNotFound, "IMS subscriber not found")

	// Without the Sh application nothing can be changed.
	put := &RepositoryDataPutInput{ID: sub.IMSSubscriberID, Body: RepositoryDataPutBody{ServiceIndication: "X", ServiceData: "<a/>"}}
	_, err = s.putIMSSubscriberRepositoryData(ctx, put)
	requireStatusDetail(t, err, http.StatusServiceUnavailable, "Sh is not running")

	fake := &fakeShRepo{row: &models.ShRepositoryData{SequenceNumber: 0}}
	s.WithShRepository(fake)
	// expected_sequence_number absent: -1 (create).
	if _, err := s.putIMSSubscriberRepositoryData(ctx, put); err != nil {
		t.Fatal(err)
	}
	put.Body.ExpectedSequenceNumber = iptr(3)
	if _, err := s.putIMSSubscriberRepositoryData(ctx, put); err != nil {
		t.Fatal(err)
	}
	if _, err := s.deleteIMSSubscriberRepositoryData(ctx, &RepositoryDataDeleteInput{ID: sub.IMSSubscriberID,
		ServiceIndication: "a b/c", ExpectedSequenceNumber: 7}); err != nil {
		t.Fatal(err)
	}
	c := fake.calls
	if len(c) != 3 || c[0].expected != -1 || *c[0].data != "<a/>" || c[1].expected != 3 ||
		c[2].si != "a b/c" || c[2].expected != 7 || c[2].data != nil {
		t.Fatalf("calls %+v", c)
	}
	_, err = s.deleteIMSSubscriberRepositoryData(ctx, &RepositoryDataDeleteInput{ID: 999, ServiceIndication: "X"})
	requireStatusDetail(t, err, http.StatusNotFound, "IMS subscriber not found")

	// Q117 a: both conflicts are 409, told apart by their detail.
	for _, tc := range []struct {
		err    error
		status int
		detail string
	}{
		{&ShRepositoryDataStaleError{Current: &models.ShRepositoryData{SequenceNumber: 4}}, http.StatusConflict, "changed since read, reload: the sequence number is now 4"},
		{&ShRepositoryDataStaleError{}, http.StatusConflict, "changed since read, reload: the repository data is not stored"},
		{ErrShUpdateInProgress, http.StatusConflict, "update in progress, retry"},
		{ErrShRepositoryDataNotFound, http.StatusNotFound, "no repository data"},
		{&ShRepositoryDataInvalidError{Reason: "service_data bad"}, http.StatusUnprocessableEntity, "service_data bad"},
		{errors.New("boom"), http.StatusInternalServerError, "db error"},
	} {
		fake.err = tc.err
		_, err := s.putIMSSubscriberRepositoryData(ctx, put)
		requireStatusDetail(t, err, tc.status, tc.detail)
	}
	fake.err = ErrShUpdateInProgress
	_, err = s.putIMSSubscriberRepositoryData(ctx, put)
	if strings.Contains(err.Error(), conflictStalePrefix) {
		t.Fatal("update-in-progress 409 reads like a stale 409")
	}
}

// The backup carries sh_repository_data, not the subscriptions (Q112); a
// restore reloads the data and deletes subscriptions to data it did not
// bring back (TS 29.328 §6.1.2.1 step 6).
func TestBackupRestoreShRepositoryData(t *testing.T) {
	s := newTestServer(t)
	sub := models.IMSSubscriber{MSISDN: "15550100"}
	mustCreate(t, s.db, &sub)
	mustCreate(t, s.db, &models.ShRepositoryData{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "KEPT", ServiceData: "<k/>"})
	mustCreate(t, s.db, &models.ShSubscription{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "KEPT",
		OriginHost: "as1.test.net", OriginRealm: "test.net", UserIdentity: "tel:+15550100"})
	mustCreate(t, s.db, &models.ShSubscription{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: "LOST",
		OriginHost: "as1.test.net", OriginRealm: "test.net", UserIdentity: "tel:+15550100"})

	doc, err := buildBackup(s.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.ShRepositoryData) != 1 || doc.ShRepositoryData[0].ServiceIndication != "KEPT" {
		t.Fatalf("backup sh_repository_data %+v", doc.ShRepositoryData)
	}
	if _, err := applyRestore(s.db, doc); err != nil {
		t.Fatal(err)
	}
	var rows []models.ShRepositoryData
	s.db.Find(&rows)
	var subs []models.ShSubscription
	s.db.Find(&subs)
	if len(rows) != 1 || rows[0].ServiceIndication != "KEPT" || len(subs) != 1 || subs[0].ServiceIndication != "KEPT" {
		t.Fatalf("after restore: data %+v, subscriptions %+v", rows, subs)
	}
}

// Through huma/chi as Start() registers them: the Service-Indication goes in
// the body or the query (decoded, any characters), expected_sequence_number
// is required for DELETE, and a 409 carries its detail.
func TestRepositoryDataHTTP(t *testing.T) {
	s := newTestServer(t)
	sub := models.IMSSubscriber{MSISDN: "15550100"}
	mustCreate(t, s.db, &sub)
	fake := &fakeShRepo{row: &models.ShRepositoryData{SequenceNumber: 0, ServiceIndication: "a b/c"}}
	s.WithShRepository(fake)
	r := chi.NewRouter()
	s.registerRoutes(humachi.New(r, huma.DefaultConfig("test", "1")))
	base := "/ims_subscriber/" + strconv.Itoa(sub.IMSSubscriberID) + "/repository_data"

	do := func(method, path, body string) *httptest.ResponseRecorder {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rd)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	if w := do(http.MethodPut, base, `{"service_indication":"a b/c","service_data":"<a/>"}`); w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, base+"?service_indication=a%20b%2Fc&expected_sequence_number=0", ""); w.Code != 204 {
		t.Fatalf("DELETE = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodDelete, base+"?service_indication=x", ""); w.Code != 422 {
		t.Fatalf("DELETE without expected_sequence_number = %d", w.Code)
	}
	if len(fake.calls) != 2 || fake.calls[0].si != "a b/c" || fake.calls[1].si != "a b/c" || fake.calls[1].expected != 0 {
		t.Fatalf("calls %+v", fake.calls)
	}
	fake.err = ErrShUpdateInProgress
	if w := do(http.MethodPut, base, `{"service_indication":"x","service_data":"<a/>","expected_sequence_number":2}`); w.Code != 409 ||
		!strings.Contains(w.Body.String(), conflictInProgressDetail) {
		t.Fatalf("PUT busy = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodGet, base, ""); w.Code != 200 {
		t.Fatalf("GET = %d", w.Code)
	}
}
