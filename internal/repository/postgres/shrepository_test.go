package postgres

import (
	"context"
	"testing"
	"time"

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
