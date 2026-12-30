package zapgorm

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

var _ gorm.ParamsFilter = (*Logger)(nil)

// TS 35.207 Test Set 1.
const (
	testKi  = "465b5ce8b199b49faa5f0a2ee238a6bc"
	testOPc = "cd63cb71954a9f4e48a5994e37a02baf"
	testADM = "adm-secret"
)

func openTestDB(t *testing.T, level gormlogger.LogLevel, slow time.Duration) (*gorm.DB, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "t.db")), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.AUC{}, &models.Subscriber{}, &models.OperationLog{}); err != nil {
		t.Fatal(err)
	}
	db.Logger = New(zap.New(core), level, slow)
	return db, logs
}

func sqlLines(logs *observer.ObservedLogs, msg string) string {
	var b strings.Builder
	for _, e := range logs.FilterMessage(msg).All() {
		b.WriteString(e.ContextMap()["sql"].(string) + "\n")
	}
	return b.String()
}

func TestNoSIMKeysInSQLLog(t *testing.T) {
	for _, c := range []struct {
		name, msg string
		level     gormlogger.LogLevel
		slow      time.Duration
	}{
		{"debug", "gorm: query", gormlogger.Info, time.Hour},
		{"slow at the default level", "gorm: slow query", gormlogger.Warn, time.Nanosecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, logs := openTestDB(t, c.level, c.slow)
			imsi, adm := "001010000000001", testADM
			auc := models.AUC{Ki: testKi, OPc: testOPc, AMF: "8000", IMSI: &imsi, ADM1: &adm}
			if err := db.Create(&auc).Error; err != nil {
				t.Fatal(err)
			}
			db.Model(&auc).Updates(map[string]any{"ki": testOPc, "opc": testKi})
			db.Where("ki = ?", testOPc).First(&models.AUC{})
			db.Create(&models.AUC{AUCID: auc.AUCID, Ki: testKi, OPc: testOPc}) // fails: the key exists
			changes := `{"after":{"ki":"` + testKi + `"}}`
			db.Create(&models.OperationLog{Changes: &changes, Operation: "create", DBTableName: "auc"})
			db.Exec("UPDATE auc SET ki = ? WHERE auc_id = ?", testKi, 1)

			for _, e := range logs.All() {
				line := strings.ToLower(e.Message)
				for k, v := range e.ContextMap() {
					if s, ok := v.(string); ok {
						line += " " + k + "=" + strings.ToLower(s)
					}
				}
				for _, secret := range []string{testKi, testOPc, testADM} {
					if strings.Contains(line, secret) {
						t.Errorf("key in the log: %s", line)
					}
				}
			}
			if got := sqlLines(logs, c.msg); strings.Count(got, "auc") < 4 || !strings.Contains(got, "operation_log") {
				t.Errorf("statements missing from the log:\n%s", got)
			}
			if logs.FilterMessage("gorm: query error").Len() != 1 {
				t.Error("the failed statement was not logged")
			}
		})
	}
}

// Other statements keep their values, also those with an auc_id.
func TestOtherValuesStayInSQLLog(t *testing.T) {
	db, logs := openTestDB(t, gormlogger.Info, time.Hour)
	if err := db.Create(&models.Subscriber{IMSI: "001010000000001", AUCID: 7}).Error; err != nil {
		t.Fatal(err)
	}
	if got := sqlLines(logs, "gorm: query"); !strings.Contains(got, "001010000000001") {
		t.Errorf("value missing: %s", got)
	}
}

// PostgreSQL has numbered placeholders and quotes names in another way.
func TestNoSIMKeysInPostgresSQL(t *testing.T) {
	core, logs := observer.New(zapcore.DebugLevel)
	db, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=192.0.2.1", PreferSimpleProtocol: true}), &gorm.Config{
		DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true, Logger: New(zap.New(core), gormlogger.Info, time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	db.Create(&models.AUC{Ki: testKi, OPc: testOPc, AMF: "8000"})
	db.Create(&models.Subscriber{IMSI: "001010000000001"})
	got := sqlLines(logs, "gorm: query")
	if !strings.Contains(got, `INSERT INTO "auc"`) || strings.Contains(got, testKi) || strings.Contains(got, testOPc) || !strings.Contains(got, "001010000000001") {
		t.Errorf("logged:\n%s", got)
	}
}
