package sh

import (
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

// The real store (SQLite here, as in production with db_type: sqlite) serves
// Sh repository data: NewHandlers finds RepositoryDataStore on it, and a UDR
// by any identity of the subscriber reads the row.
func TestUDR_RepositoryDataFromSQLiteStore(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:sh_repo_store?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.IFCProfile{IFCProfileID: 1, Name: "t", XMLData: identityTemplate}).Error; err != nil {
		t.Fatal(err)
	}
	sub := &models.IMSSubscriber{MSISDN: testMSISDN, IMSI: ptr(testIMSI), IFCProfileID: ptr(1)}
	if err := db.Create(sub).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.ShRepositoryData{IMSSubscriberID: sub.IMSSubscriberID, ServiceIndication: testSI,
		SequenceNumber: 12, ServiceData: testServiceData, LastModified: time.Now().UTC()}).Error; err != nil {
		t.Fatal(err)
	}

	h := newShTestHandlers(postgres.New(db, 2))
	if h.repoData == nil {
		t.Fatal("postgres.Store does not implement RepositoryDataStore")
	}
	ans, err := h.UDR(nil, wire(t, withServiceIndications(buildUDRByPublicIdentity(testIMPUPlus, DataReferenceRepositoryData), testSI)))
	if err != nil {
		t.Fatal(err)
	}
	requireResultCode(t, ans, diam.Success)
	ud := findAVPDirect(ans, avpUserData, Vendor3GPP)
	want := `<?xml version="1.0" encoding="UTF-8"?><Sh-Data><RepositoryData><ServiceIndication>MMTEL-Services</ServiceIndication>` +
		`<SequenceNumber>12</SequenceNumber><ServiceData>` + testServiceData + `</ServiceData></RepositoryData></Sh-Data>`
	if ud == nil || string(ud.Data.(datatype.OctetString)) != want {
		t.Fatalf("User-Data = %v\nwant %s", ud, want)
	}
}
