package crypto_test

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"testing"

	"github.com/emakeev/milenage"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	pgstore "github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
)

// TS 33.102 §C.1.1.2: "SEQHE is incremented by 1, and the new counter value is
// used to generate the next authentication vector", for each vector of a batch.
func TestSQNsWithTheRealStore(t *testing.T) {
	// TS 35.207 Test Set 1; the constants of TS 35.206 as a custom profile.
	k, _ := hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ := hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	zeros := "0000000000000000000000000000000"
	standard := &models.AlgorithmProfile{
		C1: zeros + "0", C2: zeros + "1", C3: zeros + "2", C4: zeros + "4", C5: zeros + "8",
		R1: 64, R2: 0, R3: 32, R4: 64, R5: 96,
	}
	for name, profile := range map[string]*models.AlgorithmProfile{"default": nil, "custom profile": standard} {
		t.Run(name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "t.db")), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&models.AUC{}); err != nil {
				t.Fatal(err)
			}
			auc := &models.AUC{Ki: hex.EncodeToString(k), OPc: hex.EncodeToString(opc), AMF: "8000", SQN: 320}
			if err := db.Create(auc).Error; err != nil {
				t.Fatal(err)
			}
			store, ctx := pgstore.New(db, 2), context.Background()

			next := int64(320 + 32)
			check := func(rand, autn []byte) {
				t.Helper()
				_, ak, err := milenage.F2F5(k, rand, opc)
				if err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 8)
				for i := range ak {
					b[2+i] = autn[i] ^ ak[i]
				}
				if sqn := int64(binary.BigEndian.Uint64(b)); sqn != next {
					t.Errorf("SQN %d, want %d", sqn, next)
				}
				next += 32
			}
			stored := func() {
				t.Helper()
				var row models.AUC
				if err := db.First(&row, auc.AUCID).Error; err != nil {
					t.Fatal(err)
				}
				if row.SQN != next-32 {
					t.Errorf("stored SQN %d, the last one used is %d", row.SQN, next-32)
				}
			}
			for _, n := range []uint32{1, 3, 1, 5, 2} {
				vs, err := crypto.GenerateEUTRANVectors(auc, profile, []byte{0x00, 0xf1, 0x10}, n, store, ctx)
				if err != nil || len(vs) != int(n) {
					t.Fatalf("%d vectors: %d, %v", n, len(vs), err)
				}
				for _, v := range vs {
					check(v.RAND, v.AUTN)
				}
				stored()
				q, err := crypto.GenerateEAPAKAVector(auc, profile, store, ctx)
				if err != nil {
					t.Fatal(err)
				}
				check(q.RAND, q.AUTN)
				stored()
			}
		})
	}
}
