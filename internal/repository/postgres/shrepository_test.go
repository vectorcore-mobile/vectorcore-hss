package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	pgdriver "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

func addShRepositoryData(t *testing.T, s *Store, subID int, si string, seq int, data string) {
	t.Helper()
	row := models.ShRepositoryData{IMSSubscriberID: subID, ServiceIndication: si, SequenceNumber: seq,
		ServiceData: data, LastModified: time.Now().UTC()}
	if err := s.db.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
}

// One row per IMS subscriber and Service-Indication (TS 29.328 table 7.6.1
// access key); a missing one is repository.ErrNotFound.
func TestGetShRepositoryData(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	addShRepositoryData(t, s, 1, "MMTEL-Services", 4, "<MMTelServices/>")
	addShRepositoryData(t, s, 2, "MMTEL-Services", 9, "<other/>")

	row, err := s.GetShRepositoryData(ctx, 1, "MMTEL-Services")
	if err != nil {
		t.Fatal(err)
	}
	if row.SequenceNumber != 4 || row.ServiceData != "<MMTelServices/>" {
		t.Fatalf("row = %+v", row)
	}
	if _, err := s.GetShRepositoryData(ctx, 1, "OTHER"); err != repository.ErrNotFound {
		t.Fatalf("unknown Service-Indication: err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetShRepositoryData(ctx, 3, "MMTEL-Services"); err != repository.ErrNotFound {
		t.Fatalf("unknown subscriber: err = %v, want ErrNotFound", err)
	}

	// The unique key refuses a second row for the same subscriber and
	// Service-Indication.
	dup := models.ShRepositoryData{IMSSubscriberID: 1, ServiceIndication: "MMTEL-Services", ServiceData: "<x/>"}
	if err := s.db.Create(&dup).Error; err == nil {
		t.Fatal("second row for the same subscriber and Service-Indication accepted")
	}
}

// Deleting an IMS subscriber deletes its repository data, and only its.
func TestDeleteIMSSubscriberDeletesShRepositoryData(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, sub := range []*models.IMSSubscriber{{MSISDN: "15550100"}, {MSISDN: "15550101"}} {
		if err := s.db.Create(sub).Error; err != nil {
			t.Fatal(err)
		}
		addShRepositoryData(t, s, sub.IMSSubscriberID, "MMTEL-Services", 1, "<MMTelServices/>")
	}
	gone, _ := s.GetIMSSubscriberByMSISDN(ctx, "15550100")
	kept, _ := s.GetIMSSubscriberByMSISDN(ctx, "15550101")

	if err := s.DeleteIMSSubscriberByMSISDN(ctx, "15550100"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetShRepositoryData(ctx, gone.IMSSubscriberID, "MMTEL-Services"); err != repository.ErrNotFound {
		t.Fatalf("data of the deleted subscriber: err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetShRepositoryData(ctx, kept.IMSSubscriberID, "MMTEL-Services"); err != nil {
		t.Fatalf("data of the other subscriber: %v", err)
	}
	if err := s.DeleteIMSSubscriberByMSISDN(ctx, "15550199"); err != nil {
		t.Fatalf("deleting an unknown MSISDN: %v", err)
	}
}

// UpdateShRepositoryData stores, updates and removes as decide says.
func TestUpdateShRepositoryData(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	store := func(seq int, data string) func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: seq, ServiceData: data}}, nil
		}
	}
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", store(0, "<a/>")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", func(cur *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		if cur == nil || cur.SequenceNumber != 0 || cur.ServiceData != "<a/>" {
			t.Fatalf("decide got %+v", cur)
		}
		return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: 1, ServiceData: "<b/>"}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	row, err := s.GetShRepositoryData(ctx, 1, "SI")
	if err != nil || row.SequenceNumber != 1 || row.ServiceData != "<b/>" {
		t.Fatalf("after update: %+v, %v", row, err)
	}
	refused := errorString("refused")
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return repository.ShRepositoryDataDecision{}, refused
	}); err != refused {
		t.Fatalf("decide error: got %v", err)
	}
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return repository.ShRepositoryDataDecision{Remove: true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetShRepositoryData(ctx, 1, "SI"); err != repository.ErrNotFound {
		t.Fatalf("after remove: %v", err)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

// TS 29.328 §6.1.2.1 step 5 on SQLite (Q95 test 2): while one update of a
// subscriber's Service-Indication runs, another gets ErrUpdateInProgress at
// once; other data is not blocked.
func TestUpdateShRepositoryDataSQLiteTryLock(t *testing.T) {
	s := newTestStore(t)
	assertUpdateInProgress(t, s)
}

// The same on PostgreSQL with SELECT ... FOR UPDATE NOWAIT (Q95 test 3),
// including a create that loses the race for the unique key. Runs only with
// HSS_TEST_POSTGRES_DSN set (a throwaway test database, never production).
func TestUpdateShRepositoryDataPostgresNoWait(t *testing.T) {
	dsn := os.Getenv("HSS_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("HSS_TEST_POSTGRES_DSN not set")
	}
	db, err := gorm.Open(pgdriver.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropTable(&models.ShRepositoryData{}); err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.ShRepositoryData{}); err != nil {
		t.Fatal(err)
	}
	s := New(db, 2)
	if s.db.Dialector.Name() != "postgres" {
		t.Fatal("not a PostgreSQL store")
	}
	assertUpdateInProgress(t, s)

	// Two creates of the same data: the second to commit loses the unique
	// key race (NOWAIT has no row to lock): ErrUpdateInProgress.
	ctx := context.Background()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.UpdateShRepositoryData(ctx, 9, "RACE", func(cur *models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			close(entered)
			<-release
			return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: 0, ServiceData: "<late/>"}}, nil
		})
	}()
	<-entered
	if err := s.UpdateShRepositoryData(ctx, 9, "RACE", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: 0, ServiceData: "<first/>"}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != repository.ErrUpdateInProgress {
		t.Fatalf("losing create: err = %v, want ErrUpdateInProgress", err)
	}
}

// assertUpdateInProgress holds an update of (1, "SI") open and checks that a
// second update of it is refused at once while one of (1, "OTHER") is not.
func assertUpdateInProgress(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	put := func(seq int) func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
		return func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: seq, ServiceData: "<d/>"}}, nil
		}
	}
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", put(0)); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.UpdateShRepositoryData(ctx, 1, "SI", func(*models.ShRepositoryData) (repository.ShRepositoryDataDecision, error) {
			close(entered)
			<-release
			return repository.ShRepositoryDataDecision{Store: &models.ShRepositoryData{SequenceNumber: 1, ServiceData: "<held/>"}}, nil
		})
	}()
	<-entered
	start := time.Now()
	if err := s.UpdateShRepositoryData(ctx, 1, "SI", put(1)); err != repository.ErrUpdateInProgress {
		t.Fatalf("second update: err = %v, want ErrUpdateInProgress", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("second update waited for the lock")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	row, err := s.GetShRepositoryData(ctx, 1, "SI")
	if err != nil || row.ServiceData != "<held/>" {
		t.Fatalf("after the held update: %+v, %v", row, err)
	}
	if err := s.UpdateShRepositoryData(ctx, 1, "OTHER", put(0)); err != nil {
		t.Fatalf("other Service-Indication: %v", err)
	}
}
