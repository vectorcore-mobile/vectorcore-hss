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

// TS 33.102 §6.3.5 with the real store: the next vector has to have an SQN
// above SQN_MS, or the USIM refuses it again. TS 35.207 Test Set 1.
func TestResynchroniseWithTheRealStore(t *testing.T) {
	k, _ := hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	opc, _ := hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	rand, _ := hex.DecodeString("23553cbe9637a89d218ae64dae47bf35")
	const sqnHE, sqnMS = int64(320), int64(32*4000 + 7)
	sqn := binary.BigEndian.AppendUint64(nil, uint64(sqnMS))[2:]
	_, macS, err := milenage.F1(k, sqn, rand, opc, []byte{0, 0})
	if err != nil {
		t.Fatal(err)
	}
	akS, err := milenage.F5Star(k, rand, opc)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte{}, rand...)
	for i := range sqn {
		info = append(info, sqn[i]^akS[i])
	}
	info = append(info, macS...)
	spoiled := append([]byte{}, info...)
	spoiled[29] ^= 1

	for name, c := range map[string]struct {
		info  []byte
		reset bool
		next  int64
	}{"verifies": {info, true, sqnMS + 32}, "does not verify": {spoiled, false, sqnHE + 32}} {
		t.Run(name, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "t.db")), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.AutoMigrate(&models.AUC{}); err != nil {
				t.Fatal(err)
			}
			auc := &models.AUC{Ki: hex.EncodeToString(k), OPc: hex.EncodeToString(opc), AMF: "8000", SQN: sqnHE}
			if err := db.Create(auc).Error; err != nil {
				t.Fatal(err)
			}
			store, ctx := pgstore.New(db, 2), context.Background()

			got, reset, err := crypto.Resynchronise(ctx, store, auc, nil, c.info)
			if err != nil || reset != c.reset {
				t.Fatalf("reset %v, %v", reset, err)
			}
			if got.SQN != c.next-32 {
				t.Errorf("AUC with SQN %d, want %d", got.SQN, c.next-32)
			}
			v, err := crypto.GenerateEAPAKAVector(got, nil, store, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if v.SQN != c.next {
				t.Errorf("next SQN %d, want %d", v.SQN, c.next)
			}
		})
	}
	if _, _, err := crypto.Resynchronise(context.Background(), nil, &models.AUC{}, nil, info[:29]); err == nil {
		t.Error("29 octets accepted")
	}
}
